package hubapp

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func makeCode(url, caHash, secret string) string {
	b, _ := json.Marshal(map[string]string{"u": url, "c": caHash, "s": secret})
	return JoinCodePrefix + base64.RawURLEncoding.EncodeToString(b)
}

// fakeJoinHub is a Hub that answers the join calls over TLS with its own self-signed certificate
// as its CA. decide is the status it answers after the first status call.
type fakeJoinHub struct {
	srv     *httptest.Server
	caPEM   string
	caHash  string
	mu      sync.Mutex
	claims  []map[string]string
	polls   int
	decide  string
	unknown bool
}

func newFakeJoinHub(t *testing.T, decide string) *fakeJoinHub {
	h := &fakeJoinHub{decide: decide}
	h.srv = httptest.NewTLSServer(http.HandlerFunc(h.serve))
	t.Cleanup(h.srv.Close)
	der := h.srv.Certificate().Raw
	h.caPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	sum := sha256.Sum256(der)
	h.caHash = hex.EncodeToString(sum[:])
	return h
}

func (h *fakeJoinHub) serve(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	reply := func(status int, data any) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
	}
	switch r.URL.Path {
	case "/api/hub/v1/ca":
		reply(200, map[string]string{"ca_pem": h.caPEM})
	case "/api/hub/v1/join/claim":
		if h.unknown {
			reply(404, nil)
			return
		}
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		h.claims = append(h.claims, body)
		reply(200, nil)
	case "/api/hub/v1/join/status":
		h.polls++
		status := "claimed"
		if h.polls > 1 {
			status = h.decide
		}
		reply(200, map[string]string{"status": status})
	default:
		reply(404, nil)
	}
}

func TestParseJoinCode(t *testing.T) {
	code := makeCode("https://10.0.0.1/api", "ABCD", "s3cret")
	// Line breaks from copying are ignored.
	jc, err := ParseJoinCode(code[:10] + "\n " + code[10:])
	if err != nil {
		t.Fatal(err)
	}
	if jc.HubURL != "https://10.0.0.1/api" || jc.CAHash != "abcd" || jc.Secret != "s3cret" {
		t.Errorf("got %+v", jc)
	}
	for _, bad := range []string{"", "nope", JoinCodePrefix + "!!!", makeCode("ftp://x", "", "s"), makeCode("https://x/api", "", "")} {
		if _, err := ParseJoinCode(bad); err == nil {
			t.Errorf("%q: want an error", bad)
		}
	}
}

func TestJoinApproved(t *testing.T) {
	h := newFakeJoinHub(t, "approved")
	claimed := false
	req := JoinRequest{Name: "Network", Slug: "network-app", LaunchURL: "https://10.0.0.5:3453/api/sso-callback"}
	j, err := Join(context.Background(), makeCode(h.srv.URL+"/api", h.caHash, "s3cret"), req,
		JoinOptions{PollEvery: 10 * time.Millisecond, Claimed: func() { claimed = true }})
	if err != nil {
		t.Fatal(err)
	}
	if !claimed || len(h.claims) != 1 {
		t.Fatalf("claimed=%v claims=%d", claimed, len(h.claims))
	}
	c := h.claims[0]
	if c["secret"] != "s3cret" || c["slug"] != "network-app" || c["launch_url"] != req.LaunchURL || c["app_key"] != j.AppKey || len(j.AppKey) != 64 {
		t.Errorf("claim %v, joined %+v", c, j)
	}
	if j.CAPEM != h.caPEM || j.HubURL != h.srv.URL+"/api" {
		t.Errorf("joined %+v", j)
	}
	// What Join returns is enough for New.
	if _, err := New(j.HubURL, j.AppKey, WithCA([]byte(j.CAPEM))); err != nil {
		t.Fatal(err)
	}
}

func TestJoinDeclined(t *testing.T) {
	h := newFakeJoinHub(t, "declined")
	_, err := Join(context.Background(), makeCode(h.srv.URL+"/api", h.caHash, "s"), JoinRequest{Name: "N", Slug: "n", LaunchURL: "https://x/cb"},
		JoinOptions{PollEvery: 10 * time.Millisecond})
	if !errors.Is(err, ErrJoinDeclined) {
		t.Fatalf("got %v", err)
	}
}

func TestJoinCAMismatchSendsNothing(t *testing.T) {
	h := newFakeJoinHub(t, "approved")
	wrong := hex.EncodeToString(make([]byte, 32))
	_, err := Join(context.Background(), makeCode(h.srv.URL+"/api", wrong, "s"), JoinRequest{Name: "N", Slug: "n", LaunchURL: "https://x/cb"}, JoinOptions{})
	if !errors.Is(err, ErrCAMismatch) {
		t.Fatalf("got %v", err)
	}
	if len(h.claims) != 0 {
		t.Fatal("the secret was sent to a Hub whose CA didn't match")
	}
}

func TestJoinUnknownCode(t *testing.T) {
	h := newFakeJoinHub(t, "approved")
	h.unknown = true
	_, err := Join(context.Background(), makeCode(h.srv.URL+"/api", h.caHash, "s"), JoinRequest{Name: "N", Slug: "n", LaunchURL: "https://x/cb"}, JoinOptions{})
	if !errors.Is(err, ErrJoinCodeInvalid) {
		t.Fatalf("got %v", err)
	}
}
