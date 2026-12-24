package apprequests

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func diagnoseCap() Capability {
	return Capability{
		Key: "diagnose_node", DisplayName: "Diagnose node", Kind: CapabilityRead,
		Inputs:      InputSchema{"node": "string, required"},
		ResultKinds: []ResultKind{ResultDiagnosed, ResultNeedsHuman},
		Outcomes:    []string{"healthy", "needs_rebuild"},
		MaxHours:    4,
	}
}

func rebuildCap() Capability {
	return Capability{
		Key: "rebuild_node", Kind: CapabilityWrite,
		ResultKinds: []ResultKind{ResultResolved, ResultNeedsHuman},
		MaxHours:    24,
	}
}

func TestAppCapabilityValidate(t *testing.T) {
	orderCap := Capability{Key: "order", Kind: CapabilityTask, ResultKinds: []ResultKind{ResultResolved, ResultNeedsHuman}, MaxHours: 720}
	for _, c := range []Capability{diagnoseCap(), rebuildCap(), orderCap} {
		if err := c.Validate(); err != nil {
			t.Errorf("%s refused: %v", c.Key, err)
		}
	}
	bad := map[string]func(*Capability){
		"key":              func(c *Capability) { c.Key = "Diagnose-Node" },
		"kind":             func(c *Capability) { c.Kind = "admin" },
		"no kinds":         func(c *Capability) { c.ResultKinds = nil },
		"unknown kind":     func(c *Capability) { c.ResultKinds = append(c.ResultKinds, "fixed") },
		"dup kind":         func(c *Capability) { c.ResultKinds = append(c.ResultKinds, ResultDiagnosed) },
		"read resolves":    func(c *Capability) { c.ResultKinds = append(c.ResultKinds, ResultResolved) },
		"diagnosed no out": func(c *Capability) { c.Outcomes = nil },
		"bad outcome":      func(c *Capability) { c.Outcomes = []string{"Needs Rebuild"} },
		"dup outcome":      func(c *Capability) { c.Outcomes = []string{"healthy", "healthy"} },
		"hours":            func(c *Capability) { c.MaxHours = 0 },
	}
	for name, change := range bad {
		c := diagnoseCap()
		change(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestAppRequestResultValidate(t *testing.T) {
	d, w := diagnoseCap(), rebuildCap()
	ok := []struct {
		r Result
		c *Capability
	}{
		{Result{Kind: ResultDiagnosed, Outcome: "needs_rebuild", Evidence: json.RawMessage(`{"disk":"sda"}`)}, &d},
		{Result{Kind: ResultNeedsHuman, Note: "BMC not answering"}, &d},
		{Result{Kind: ResultRejected, Note: "not installed"}, &d}, // rejected always allowed
		{Result{Kind: ResultResolved}, &w},
		{Result{Kind: ResultResolved}, nil},
	}
	for i, c := range ok {
		if err := c.r.Validate(c.c); err != nil {
			t.Errorf("ok %d refused: %v", i, err)
		}
	}
	bad := []struct {
		name string
		r    Result
		c    *Capability
	}{
		{"unknown kind", Result{Kind: "fixed"}, nil},
		{"diagnosed without outcome", Result{Kind: ResultDiagnosed}, nil},
		{"outcome on resolved", Result{Kind: ResultResolved, Outcome: "healthy"}, nil},
		{"needs_human without note", Result{Kind: ResultNeedsHuman}, nil},
		{"evidence not json", Result{Kind: ResultResolved, Evidence: json.RawMessage(`{not`)}, nil},
		{"evidence too big", Result{Kind: ResultResolved, Evidence: json.RawMessage(`"` + strings.Repeat("x", MaxEvidenceLen) + `"`)}, nil},
		{"kind not declared", Result{Kind: ResultResolved}, &d},
		{"outcome not declared", Result{Kind: ResultDiagnosed, Outcome: "bad_nic"}, &d},
	}
	for _, c := range bad {
		if err := c.r.Validate(c.c); err == nil {
			t.Errorf("%s: accepted", c.name)
		}
	}
}

func TestAppRequestAndUpdateValidate(t *testing.T) {
	r := Request{RequestID: "r1", OrganizationID: "o1", Capability: "diagnose_node", ReplyBy: time.Now().Add(time.Hour)}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Request){
		"no id":           func(r *Request) { r.RequestID = " " },
		"no org":          func(r *Request) { r.OrganizationID = "" },
		"bad cap":         func(r *Request) { r.Capability = "../x" },
		"no replyby":      func(r *Request) { r.ReplyBy = time.Time{} },
		"bad resource id": func(r *Request) { r.Resource, r.ResourceID = "gpu-17", "r-7f3a" },
		"id, no resource": func(r *Request) { r.ResourceID = "7f3a0000-0000-4000-8000-000000000001" },
	} {
		c := r
		change(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	withID := r
	withID.Resource, withID.ResourceID = "gpu-17", "7f3a0000-0000-4000-8000-000000000001"
	if err := withID.Validate(); err != nil {
		t.Errorf("a resource with its ID refused: %v", err)
	}
	if (Update{Text: "rebuild scheduled"}).Validate() != nil {
		t.Error("good update refused")
	}
	if (Update{Text: "  "}).Validate() == nil || (Update{Text: strings.Repeat("x", MaxUpdateLen+1)}).Validate() == nil {
		t.Error("bad update accepted")
	}
}

func TestAppRequestTicketJSON(t *testing.T) {
	r := Request{RequestID: "r1", OrganizationID: "o1", Capability: "diagnose_node", ReplyBy: time.Now(),
		Context: Context{Ticket: &Ticket{Number: "48213", URL: "https://sor.example/t/48213"}}}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var back Request
	if err := json.Unmarshal(b, &back); err != nil || back.Context.Ticket == nil || back.Context.Ticket.Number != "48213" {
		t.Errorf("ticket lost: %s", b)
	}
	// No ticket: the field is left out, so apps built on v1.20 read the same request.
	b, _ = json.Marshal(Request{RequestID: "r1"})
	if strings.Contains(string(b), "ticket") {
		t.Errorf("empty ticket sent: %s", b)
	}
}

// v1.22: a request carries the ticket's title and description; both are left out when empty, so a
// request from an older console reads as before, and an older app simply ignores them.
func TestAppRequestTicketTitleDescription(t *testing.T) {
	desc := "Order: ORD-10421\nCustomer: acme-ai\nItem: gpu-h100-8x x 2"
	r := Request{RequestID: "r1", Context: Context{Ticket: &Ticket{
		Number: "48213", Title: "Order ORD-10421 — Acme AI", Description: desc}}}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var back Request
	if err := json.Unmarshal(b, &back); err != nil || back.Context.Ticket.Title != "Order ORD-10421 — Acme AI" || back.Context.Ticket.Description != desc {
		t.Fatalf("title/description lost: %s", b)
	}
	b, _ = json.Marshal(Request{Context: Context{Ticket: &Ticket{Number: "1"}}})
	if strings.Contains(string(b), "title") || strings.Contains(string(b), "description") {
		t.Errorf("empty title/description sent: %s", b)
	}
}

// v1.28: a request carries the resource it's about and the ticket's standard fields; a result can
// name the resource the app found. All are left out when empty, so older apps and consoles read the
// same JSON as before.
func TestAppRequestResourceAndTicketFields(t *testing.T) {
	opened := time.Date(2026, 12, 3, 9, 14, 0, 0, time.UTC)
	r := Request{RequestID: "r1", OrganizationID: "o1", Capability: "diagnose_vm", ReplyBy: time.Now(), Resource: "vm-web-07",
		Context: Context{Ticket: &Ticket{Number: "48213", Status: "Open", Priority: "High",
			Requester: "Jane Doe", Customer: "Acme AI", Category: "Virtual Machines", Type: "Incident", Opened: &opened}}}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var back Request
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	tk := back.Context.Ticket
	if back.Resource != "vm-web-07" || tk.Status != "Open" || tk.Priority != "High" || tk.Requester != "Jane Doe" ||
		tk.Customer != "Acme AI" || tk.Category != "Virtual Machines" || tk.Type != "Incident" || tk.Opened == nil || !tk.Opened.Equal(opened) {
		t.Fatalf("fields lost: %s", b)
	}
	b, _ = json.Marshal(Request{Context: Context{Ticket: &Ticket{Number: "1"}}})
	for _, k := range []string{"resource", "status", "priority", "requester", "assignee", "opened", "updated", "customer", "category", "type"} {
		if strings.Contains(string(b), `"`+k+`"`) {
			t.Errorf("empty %s sent: %s", k, b)
		}
	}

	r.Resource = strings.Repeat("é", MaxResourceLen) // 255 characters, 510 bytes: fits a VARCHAR(255)
	if err := r.Validate(); err != nil {
		t.Errorf("255-character resource refused: %v", err)
	}
	for _, bad := range []string{strings.Repeat("x", MaxResourceLen+1), "vm-web-07\nrm", "vm\tweb"} {
		r.Resource = bad
		if r.Validate() == nil {
			t.Errorf("resource %q accepted on a request", bad)
		}
	}
	res := Result{Kind: ResultNeedsHuman, Note: "why", Resource: strings.Repeat("x", MaxResourceLen+1)}
	if res.Validate(nil) == nil {
		t.Error("over-long resource accepted on a result")
	}
	res.Resource = "vm-web-07\r\n"
	if res.Validate(nil) == nil {
		t.Error("resource with a control character accepted on a result")
	}
	res.Resource = "vm-web-07"
	if err := res.Validate(nil); err != nil {
		t.Errorf("result with a resource refused: %v", err)
	}
}

func TestTicketDescription(t *testing.T) {
	if got := TicketDescription("short"); got != "short" {
		t.Errorf("short text changed: %q", got)
	}
	long := strings.Repeat("é", TicketDescriptionMax) // 2 bytes each — the cut lands mid-character
	got := TicketDescription(long)
	if len(got) > TicketDescriptionMax || !strings.HasSuffix(got, "…") || !utf8.ValidString(got) {
		t.Errorf("cut to %d bytes, valid UTF-8 %v", len(got), utf8.ValidString(got))
	}
}
