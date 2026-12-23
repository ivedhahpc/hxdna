package ops

import (
	"encoding/json"
	"github.com/ivedhahpc/hxdna/worker"
	"strings"
	"testing"
)

// Console reads the diagnose contract and every diagnosis by JSON name. Pin them.
// A DiagnoseEntry's ContractEntry fields sit at the top level, beside its own.
func TestDiagnoseWireNames(t *testing.T) {
	m := Contract{
		Triage: []TriageEntry{{ContractEntry: worker.ContractEntry{ActionKey: "triage"}, PossibleOutcomes: []TriageOutcomeDescriptor{
			{Value: "maintenance_required", Triggers: []string{"agent_down"}},
		}}},
		Diagnose: []DiagnoseEntry{{
			ContractEntry:  worker.ContractEntry{ActionKey: "diagnose_agent"},
			Triggers:       []string{"agent_down"},
			PossibleCauses: []CauseDescriptor{{Value: "cert_expired", FixOwner: FixOwnerPlatform, Description: "d"}},
		}},
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"possible_outcomes":[{"value":"maintenance_required","description":"","triggers":["agent_down"]}]`,
		`"diagnose":[{"action_key":"diagnose_agent"`, `"triggers":["agent_down"]`,
		`"possible_causes":[{"value":"cert_expired","fix_owner":"platform","description":"d"}]`,
	} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("contract JSON missing %s: %s", want, raw)
		}
	}

	res, err := json.Marshal(DiagnosisResult{
		Cause:  "cert_expired",
		Chain:  []DiagnosisStep{{Question: "Running?", Answer: DiagnosisNo, Reason: "activating"}},
		Detail: []DiagnosisDetail{{Name: "exit_error", Value: "certificate is expired"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"cause":"cert_expired","chain":[{"question":"Running?","answer":"no","reason":"activating"}],"detail":[{"name":"exit_error","value":"certificate is expired"}]}`
	if got := string(res); got != want {
		t.Errorf("diagnosis JSON = %s", got)
	}
}

// The control plane reads alert types and each alert's type by JSON name. Pin them.
func TestAlertTypeWireNames(t *testing.T) {
	m := Contract{Alerts: &AlertPolicy{
		RecheckIntervalSeconds: 600, MaxRetries: 2,
		Types: []AlertTypeEntry{{Type: "unlisted_node", Name: "Unlisted node", Description: "d", ResourceType: "machine", MaxRetries: 3}},
	}}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	want := `"alerts":{"recheck_interval_seconds":600,"max_retries":2,"types":[{"type":"unlisted_node","name":"Unlisted node","description":"d","resource_type":"machine","max_retries":3}]}`
	if !strings.Contains(string(raw), want) {
		t.Errorf("contract JSON missing %s: %s", want, raw)
	}

	card, err := json.Marshal(AlertCard{Type: "unlisted_node", ResourceID: "n1"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(card), `{"type":"unlisted_node","resource_id":"n1"`) {
		t.Errorf("alert card JSON = %s", card)
	}
}

// A worker that sets no alert types or card type sends neither.
func TestAlertTypesOmittedWhenEmpty(t *testing.T) {
	raw, err := json.Marshal(Contract{Alerts: &AlertPolicy{RecheckIntervalSeconds: 600, MaxRetries: 2}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "types") {
		t.Errorf("empty Types serialized: %s", raw)
	}
	card, err := json.Marshal(AlertCard{ResourceID: "n1"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(card), `"type"`) {
		t.Errorf("empty Type serialized: %s", card)
	}
}

func TestAlertPolicyValidate(t *testing.T) {
	typ := func(key string, interval, retries int) AlertTypeEntry {
		return AlertTypeEntry{Type: key, Name: "n", Description: "d", RecheckIntervalSeconds: interval, MaxRetries: retries}
	}
	withSeverity := func(sev string) AlertTypeEntry {
		t := typ("port_down", 0, 0)
		t.Severity = sev
		return t
	}
	cases := []struct {
		name string
		p    AlertPolicy
		ok   bool
	}{
		{"default only", AlertPolicy{RecheckIntervalSeconds: 600, MaxRetries: 2}, true},
		{"types on the default", AlertPolicy{RecheckIntervalSeconds: 600, MaxRetries: 2, Types: []AlertTypeEntry{typ("port_down", 0, 0)}}, true},
		{"types longer than the default", AlertPolicy{RecheckIntervalSeconds: 600, MaxRetries: 2, Types: []AlertTypeEntry{typ("port_down", 900, 3)}}, true},
		{"no default interval", AlertPolicy{MaxRetries: 2}, false},
		{"no default retries", AlertPolicy{RecheckIntervalSeconds: 600}, false},
		{"types without a default", AlertPolicy{Types: []AlertTypeEntry{typ("port_down", 600, 2)}}, false},
		{"shorter interval", AlertPolicy{RecheckIntervalSeconds: 600, MaxRetries: 2, Types: []AlertTypeEntry{typ("port_down", 300, 0)}}, false},
		{"fewer retries", AlertPolicy{RecheckIntervalSeconds: 600, MaxRetries: 2, Types: []AlertTypeEntry{typ("port_down", 0, 1)}}, false},
		{"negative timing", AlertPolicy{RecheckIntervalSeconds: 600, MaxRetries: 2, Types: []AlertTypeEntry{typ("port_down", -1, 0)}}, false},
		{"duplicate key", AlertPolicy{RecheckIntervalSeconds: 600, MaxRetries: 2, Types: []AlertTypeEntry{typ("port_down", 0, 0), typ("port_down", 0, 0)}}, false},
		{"empty key", AlertPolicy{RecheckIntervalSeconds: 600, MaxRetries: 2, Types: []AlertTypeEntry{typ("", 0, 0)}}, false},
		{"upper case key", AlertPolicy{RecheckIntervalSeconds: 600, MaxRetries: 2, Types: []AlertTypeEntry{typ("Port_Down", 0, 0)}}, false},
		{"key starts with a digit", AlertPolicy{RecheckIntervalSeconds: 600, MaxRetries: 2, Types: []AlertTypeEntry{typ("1port", 0, 0)}}, false},
		{"no name", AlertPolicy{RecheckIntervalSeconds: 600, MaxRetries: 2, Types: []AlertTypeEntry{{Type: "port_down", Description: "d"}}}, false},
		{"no description", AlertPolicy{RecheckIntervalSeconds: 600, MaxRetries: 2, Types: []AlertTypeEntry{{Type: "port_down", Name: "n"}}}, false},
		{"known severity", AlertPolicy{RecheckIntervalSeconds: 600, MaxRetries: 2, Types: []AlertTypeEntry{withSeverity("critical")}}, true},
		{"unknown severity", AlertPolicy{RecheckIntervalSeconds: 600, MaxRetries: 2, Types: []AlertTypeEntry{withSeverity("High")}}, false},
		{"default interval over cap", AlertPolicy{RecheckIntervalSeconds: MaxAlertRecheckIntervalSeconds + 1, MaxRetries: 2}, false},
		{"default retries over cap", AlertPolicy{RecheckIntervalSeconds: 600, MaxRetries: MaxAlertRetries + 1}, false},
		{"type interval at cap", AlertPolicy{RecheckIntervalSeconds: 600, MaxRetries: 2, Types: []AlertTypeEntry{typ("port_down", MaxAlertRecheckIntervalSeconds, MaxAlertRetries)}}, true},
		{"type interval over cap", AlertPolicy{RecheckIntervalSeconds: 600, MaxRetries: 2, Types: []AlertTypeEntry{typ("port_down", MaxAlertRecheckIntervalSeconds+1, 0)}}, false},
		{"type retries over cap", AlertPolicy{RecheckIntervalSeconds: 600, MaxRetries: 2, Types: []AlertTypeEntry{typ("port_down", 0, MaxAlertRetries+1)}}, false},
	}
	for _, c := range cases {
		if err := c.p.Validate(); (err == nil) != c.ok {
			t.Errorf("%s: Validate() = %v, want ok=%v", c.name, err, c.ok)
		}
	}
}

func TestAlertPolicyTimingFor(t *testing.T) {
	p := AlertPolicy{RecheckIntervalSeconds: 600, MaxRetries: 2, Types: []AlertTypeEntry{
		{Type: "port_down", Name: "Port down", RecheckIntervalSeconds: 900},
		{Type: "device_down", Name: "Device down", MaxRetries: 4},
		// Shorter than the default — Validate would reject it, but TimingFor still floors it.
		{Type: "flappy", Name: "Flappy", RecheckIntervalSeconds: 60, MaxRetries: 1},
	}}
	cases := []struct {
		alertType         string
		interval, retries int
		declared          bool
	}{
		{"port_down", 900, 2, true},
		{"device_down", 600, 4, true},
		{"flappy", 600, 2, true},
		{"sensor", 600, 2, false},
		{"", 600, 2, false},
	}
	for _, c := range cases {
		interval, retries, declared := p.TimingFor(c.alertType)
		if interval != c.interval || retries != c.retries || declared != c.declared {
			t.Errorf("TimingFor(%q) = %d, %d, %v; want %d, %d, %v", c.alertType, interval, retries, declared, c.interval, c.retries, c.declared)
		}
	}
}

// A worker with no diagnoses sends no diagnose list, and its entries carry no triggers.
func TestDiagnoseOmittedWhenEmpty(t *testing.T) {
	raw, err := json.Marshal(Contract{Triage: []TriageEntry{{
		ContractEntry: worker.ContractEntry{ActionKey: "triage"}, PossibleOutcomes: []TriageOutcomeDescriptor{{Value: "ok"}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, absent := range []string{`"diagnose"`, "triggers", "possible_causes"} {
		if strings.Contains(string(raw), absent) {
			t.Errorf("%s serialized: %s", absent, raw)
		}
	}
}

// Set puts the contract under ops/v1, beside any other extension, and From reads it back.
func TestSetAndFrom(t *testing.T) {
	m := worker.Manifest{WorkerType: "w", Extensions: map[string]json.RawMessage{"provision.build": json.RawMessage(`{}`)}}
	c := Contract{
		Triage:           []TriageEntry{{ContractEntry: worker.ContractEntry{ActionKey: "triage"}, PossibleOutcomes: []TriageOutcomeDescriptor{{Value: "ok"}}}},
		Lookup:           []LookupEntry{{ContractEntry: worker.ContractEntry{ActionKey: "find"}, SensitiveFields: []string{"customer_name"}}},
		Alerts:           &AlertPolicy{RecheckIntervalSeconds: 600, MaxRetries: 2},
		EnrichCommandKey: "find",
	}
	if err := Set(&m, c); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.Extensions["provision.build"]; !ok {
		t.Error("Set dropped another extension")
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"extensions":{"ops/v1":{"triage":[{"action_key":"triage"`, `"possible_outcomes":[{"value":"ok"`, `"sensitive_fields":["customer_name"]`, `"enrich_command_key":"find"`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("manifest JSON missing %s: %s", want, raw)
		}
	}
	var back worker.Manifest
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	got, err := From(back)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Triage) != 1 || got.Triage[0].ActionKey != "triage" || got.Triage[0].PossibleOutcomes[0].Value != "ok" ||
		got.Lookup[0].SensitiveFields[0] != "customer_name" || got.Alerts.RecheckIntervalSeconds != 600 || got.EnrichCommandKey != "find" {
		t.Errorf("From = %+v", got)
	}
}

// No ops/v1 is the zero Contract; a bad alert policy is refused by Set.
func TestFromNoneAndSetInvalid(t *testing.T) {
	c, err := From(worker.Manifest{})
	if err != nil || c.Alerts != nil || len(c.Triage) != 0 {
		t.Errorf("From(no extension) = %+v, %v", c, err)
	}
	var m worker.Manifest
	if err := Set(&m, Contract{Alerts: &AlertPolicy{}}); err == nil {
		t.Error("Set accepted an alert policy with no recheck interval")
	}
	if m.Extensions != nil {
		t.Errorf("Set stored a refused contract: %s", m.Extensions[Extension])
	}
}

func TestIdentifyEntry(t *testing.T) {
	e := IdentifyEntry{CommandKey: "identify", System: "netbox", Keys: []KeyScheme{
		{Scheme: "serial", Strong: true}, {Scheme: "hostname"},
	}}
	if err := e.Validate(); err != nil {
		t.Fatalf("valid entry refused: %v", err)
	}
	for name, bad := range map[string]IdentifyEntry{
		"no command": {System: "netbox", Keys: e.Keys},
		"no system":  {CommandKey: "identify", Keys: e.Keys},
		"no keys":    {CommandKey: "identify", System: "netbox"},
		"twice":      {CommandKey: "identify", System: "netbox", Keys: []KeyScheme{{Scheme: "ip"}, {Scheme: "ip"}}},
	} {
		if bad.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if s, ok := e.Strong("serial"); !s || !ok {
		t.Error("serial should be declared and strong")
	}
	if _, ok := e.Strong("mac"); ok {
		t.Error("mac is not declared")
	}

	good := IdentifyResult{Records: []IdentifyRecord{{LocalID: "812", Keys: []Key{{Scheme: "serial", Value: "SN-9X41K"}}}}}
	if err := e.CheckResult(good); err != nil {
		t.Fatalf("good result refused: %v", err)
	}
	for name, bad := range map[string]IdentifyResult{
		"no local id":    {Records: []IdentifyRecord{{Keys: good.Records[0].Keys}}},
		"no keys":        {Records: []IdentifyRecord{{LocalID: "812"}}},
		"unknown scheme": {Records: []IdentifyRecord{{LocalID: "812", Keys: []Key{{Scheme: "mac", Value: "aa"}}}}},
		"empty value":    {Records: []IdentifyRecord{{LocalID: "812", Keys: []Key{{Scheme: "serial"}}}}},
	} {
		if e.CheckResult(bad) == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	var m worker.Manifest
	if err := Set(&m, Contract{Identify: &IdentifyEntry{System: "netbox"}}); err == nil {
		t.Error("Set accepted an identify entry with no command")
	}
}
