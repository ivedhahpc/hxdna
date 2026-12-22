package hubapp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const testKey = "app-key-1"

// fakeHub answers the /hub/v1 calls these tests make, counting them.
type fakeHub struct {
	srv       *httptest.Server
	checks    atomic.Int32
	verifies  atomic.Int32
	manifests atomic.Int32
	beats     atomic.Int32
	active    atomic.Bool
	down      atomic.Bool
	mu        sync.Mutex
	lastBeat  Heartbeat
	// duringCheck, if set, runs while an access check is being answered.
	duringCheck func()
}

func newFakeHub(t *testing.T) *fakeHub {
	h := &fakeHub{}
	h.active.Store(true)
	h.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h.down.Load() {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+testKey {
			reply(w, http.StatusUnauthorized, "Unauthorized", nil)
			return
		}
		switch r.Method + " " + r.URL.Path {
		case "POST /hub/v1/sign-ins/redeem":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["code"] != "good" {
				reply(w, http.StatusUnauthorized, "Unauthorized", nil)
				return
			}
			reply(w, 200, "Success", SignIn{Person: PersonRef{ID: "p1", Name: "Alex", Email: "a@x"}, Organization: OrganizationRef{ID: "o1", Name: "Meridian"}, Role: RoleOperator})
		case "POST /hub/v1/access/check":
			h.checks.Add(1)
			if h.duringCheck != nil {
				h.duringCheck()
			}
			if h.active.Load() {
				reply(w, 200, "Success", Access{Active: true, Role: RoleAdmin})
			} else {
				reply(w, 200, "Success", Access{Active: false})
			}
		case "POST /hub/v1/tokens/verify":
			h.verifies.Add(1)
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["token"] != "hub_good" {
				reply(w, http.StatusNotFound, "NotFound", nil)
				return
			}
			reply(w, 200, "Success", TokenIdentity{Person: PersonRef{ID: "p1"}, Organization: OrganizationRef{ID: "o1"}, Role: RoleObserver})
		case "PUT /hub/v1/manifest":
			h.manifests.Add(1)
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["contract_version"] != ContractVersion {
				reply(w, http.StatusBadRequest, "BadRequest", nil)
				return
			}
			reply(w, 200, "Success", ManifestResult{ContractVersion: ContractVersion, Permissions: []string{}})
		case "POST /hub/v1/heartbeat":
			h.beats.Add(1)
			var hb Heartbeat
			_ = json.NewDecoder(r.Body).Decode(&hb)
			h.mu.Lock()
			h.lastBeat = hb
			h.mu.Unlock()
			reply(w, 200, "Success", nil)
		case "GET /hub/v1/rooms":
			reply(w, 200, "Success", []Room{{Interface: Interface{Name: "app-requests", Version: 1}, Role: RoleConsumer,
				Members: []Member{{Slug: "console", Name: "Ops Console"}}, Bus: Bus{URL: "tls://hub:4224", User: "network"}}})
		case "GET /hub/v1/organizations":
			reply(w, 200, "Success", []Organization{{ID: "o1", Name: "Meridian"}, {ID: "o2", Name: "Nordic"}})
		case "POST /hub/v1/install-proofs":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["organization_id"] != "o1" {
				reply(w, http.StatusNotFound, "NotFound", nil)
				return
			}
			reply(w, http.StatusCreated, "Created", InstallProof{Proof: "proof-1", ExpiresAt: time.Now().Add(5 * time.Minute)})
		case "POST /hub/v1/install-proofs/verify":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["proof"] != "proof-1" {
				reply(w, http.StatusNotFound, "NotFound", nil)
				return
			}
			reply(w, 200, "Success", VerifiedInstall{App: AppRef{ID: "a1", Slug: "network", Name: "Network"}, Organization: OrganizationRef{ID: "o1", Name: "Meridian"}})
		case "POST /hub/v1/access-requests/r1/approve":
			reply(w, http.StatusConflict, "Conflict", nil)
		default:
			reply(w, http.StatusNotFound, "NotFound", nil)
		}
	}))
	t.Cleanup(h.srv.Close)
	return h
}

func reply(w http.ResponseWriter, status int, code string, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	body := map[string]any{"message": code, "requestId": "req-1", "code": code}
	if data != nil {
		body["data"] = data
	}
	_ = json.NewEncoder(w).Encode(body)
}

func newClient(t *testing.T, h *fakeHub, key string) *Client {
	c, err := New(h.srv.URL, key)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestNewRejectsBadInput(t *testing.T) {
	if _, err := New("hub.example.com", "k"); err == nil {
		t.Error("URL without scheme accepted")
	}
	if _, err := New("https://hub.example.com", " "); err == nil {
		t.Error("blank key accepted")
	}
	if _, err := New("https://hub.example.com", "k", WithCA([]byte("not a pem"))); err == nil {
		t.Error("bad CA accepted")
	}
}

func TestRedeemAndErrors(t *testing.T) {
	h := newFakeHub(t)
	c := newClient(t, h, testKey)
	ctx := context.Background()

	s, err := c.RedeemSignIn(ctx, "good")
	if err != nil || s.Person.Name != "Alex" || s.Organization.ID != "o1" || s.Role != RoleOperator {
		t.Fatalf("redeem: %+v %v", s, err)
	}
	if _, err := c.RedeemSignIn(ctx, "used"); !errors.Is(err, ErrUnauthorized) {
		t.Errorf("bad code: got %v, want ErrUnauthorized", err)
	}
	if _, err := newClient(t, h, "wrong").Organizations(ctx); !errors.Is(err, ErrUnauthorized) {
		t.Errorf("bad key: got %v, want ErrUnauthorized", err)
	}
	if _, err := c.ApproveAccessRequest(ctx, "r1", RoleOperator); !errors.Is(err, ErrConflict) {
		t.Errorf("approve: got %v, want ErrConflict", err)
	}
	var he *Error
	if _, err := c.Person(ctx, "o1", "nobody"); !errors.As(err, &he) || he.RequestID != "req-1" || !errors.Is(err, ErrNotFound) {
		t.Errorf("person: got %v", err)
	}
}

func TestInstallProofs(t *testing.T) {
	h := newFakeHub(t)
	c := newClient(t, h, testKey)
	ctx := context.Background()

	p, err := c.ProveInstall(ctx, "o1")
	if err != nil || p.Proof != "proof-1" || p.ExpiresAt.IsZero() {
		t.Fatalf("prove: %+v %v", p, err)
	}
	if _, err := c.ProveInstall(ctx, "o2"); !errors.Is(err, ErrNotFound) {
		t.Errorf("prove for an org that didn't install: got %v, want ErrNotFound", err)
	}
	v, err := c.VerifyInstall(ctx, p.Proof)
	if err != nil || v.App.Slug != "network" || v.Organization.ID != "o1" {
		t.Fatalf("verify: %+v %v", v, err)
	}
	if _, err := c.VerifyInstall(ctx, "used"); !errors.Is(err, ErrNotFound) {
		t.Errorf("bad proof: got %v, want ErrNotFound", err)
	}
}

func TestKeepConnectedHandsEachOrgAProof(t *testing.T) {
	h := newFakeHub(t)
	c := newClient(t, h, testKey)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var mu sync.Mutex
	got := map[string]string{}
	var lines []string
	done := make(chan struct{})
	go func() {
		c.KeepConnected(ctx, func(_ context.Context, org Organization, proof string) error {
			mu.Lock()
			defer mu.Unlock()
			got[org.ID] = proof
			return nil
		}, ConnectOptions{Every: time.Hour, Logf: func(f string, a ...any) {
			mu.Lock()
			lines = append(lines, f)
			mu.Unlock()
		}})
		close(done)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for {
		mu.Lock()
		n := len(lines)
		mu.Unlock()
		if n >= 2 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	mu.Lock()
	defer mu.Unlock()
	// o1 installed the app (the fake proves it); o2 didn't, so connect is never called for it.
	if got["o1"] != "proof-1" || len(got) != 1 {
		t.Errorf("connect calls: %v", got)
	}
	if len(lines) != 2 {
		t.Errorf("want one line per organization, got %v", lines)
	}
}

func TestGateSessionChecksEveryFiveMinutes(t *testing.T) {
	h := newFakeHub(t)
	g := newClient(t, h, testKey).NewGate()
	now := time.Now()
	g.now = func() time.Time { return now }
	ctx := context.Background()

	g.Remember(&SignIn{Person: PersonRef{ID: "p1"}, Organization: OrganizationRef{ID: "o1"}, Role: RoleOperator})
	a, stale, err := g.Session(ctx, "p1", "o1", RoleOperator)
	if err != nil || !a.Active || a.Role != RoleOperator || stale || h.checks.Load() != 0 {
		t.Fatalf("within 5 min after sign-in: %+v stale=%v err=%v checks=%d", a, stale, err, h.checks.Load())
	}

	now = now.Add(5*time.Minute + time.Second)
	a, _, _ = g.Session(ctx, "p1", "o1", RoleOperator)
	if !a.Active || a.Role != RoleAdmin || h.checks.Load() != 1 {
		t.Fatalf("after 5 min the Hub's role wins: %+v checks=%d", a, h.checks.Load())
	}

	h.active.Store(false)
	now = now.Add(5*time.Minute + time.Second)
	if a, _, _ = g.Session(ctx, "p1", "o1", RoleOperator); a.Active {
		t.Fatal("removed person still active")
	}
}

func TestGateSessionKeepsWorkingWhileHubDown(t *testing.T) {
	h := newFakeHub(t)
	g := newClient(t, h, testKey).NewGate()
	now := time.Now()
	g.now = func() time.Time { return now }
	ctx := context.Background()
	h.down.Store(true)

	// Never checked (app restarted): trust the session's own role.
	a, stale, err := g.Session(ctx, "p2", "o1", RoleObserver)
	if err != nil || !a.Active || a.Role != RoleObserver || !stale {
		t.Fatalf("no answer yet, Hub down: %+v stale=%v err=%v", a, stale, err)
	}

	// Last answer was "inactive": the Hub being down doesn't bring access back.
	h.down.Store(false)
	h.active.Store(false)
	now = now.Add(6 * time.Minute)
	if a, _, _ = g.Session(ctx, "p2", "o1", RoleObserver); a.Active {
		t.Fatal("expected inactive")
	}
	h.down.Store(true)
	now = now.Add(6 * time.Minute)
	if a, stale, _ = g.Session(ctx, "p2", "o1", RoleObserver); a.Active || !stale {
		t.Fatalf("Hub down after a removal: %+v stale=%v", a, stale)
	}
}

func TestGateSessionDeniesOnRefusal(t *testing.T) {
	h := newFakeHub(t)
	g := newClient(t, h, "wrong").NewGate()
	if _, _, err := g.Session(context.Background(), "p1", "o1", RoleAdmin); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("got %v, want ErrUnauthorized", err)
	}
}

func TestGateTokenCachesSixtySeconds(t *testing.T) {
	h := newFakeHub(t)
	g := newClient(t, h, testKey).NewGate()
	now := time.Now()
	g.now = func() time.Time { return now }
	ctx := context.Background()

	for i := 0; i < 3; i++ {
		if id, err := g.Token(ctx, "hub_good"); err != nil || id.Role != RoleObserver {
			t.Fatalf("token: %+v %v", id, err)
		}
		if _, err := g.Token(ctx, "hub_bad"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("bad token: %v", err)
		}
	}
	if h.verifies.Load() != 2 {
		t.Fatalf("verifies = %d, want 2 (one per token)", h.verifies.Load())
	}
	now = now.Add(61 * time.Second)
	h.down.Store(true)
	if _, err := g.Token(ctx, "hub_good"); err == nil {
		t.Fatal("a token must not be trusted while the Hub is down")
	}
}

func TestRunSendsManifestThenHeartbeats(t *testing.T) {
	h := newFakeHub(t)
	c := newClient(t, h, testKey)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		c.Run(ctx, func() Manifest { return Manifest{Description: "Test app", Version: "1.2.3"} }, RunOptions{Every: 20 * time.Millisecond})
		close(done)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for h.beats.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done

	if h.manifests.Load() != 1 {
		t.Errorf("manifests = %d, want exactly 1 once accepted", h.manifests.Load())
	}
	if h.beats.Load() < 3 {
		t.Errorf("beats = %d, want ≥ 3", h.beats.Load())
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.lastBeat.Status != StatusOK || h.lastBeat.Version != "1.2.3" {
		t.Errorf("heartbeat = %+v, want ok with the manifest's version", h.lastBeat)
	}
}

func TestRunResendsAChangedManifest(t *testing.T) {
	h := newFakeHub(t)
	c := newClient(t, h, testKey)
	var mu sync.Mutex
	desc := "first"
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		c.Run(ctx, func() Manifest {
			mu.Lock()
			defer mu.Unlock()
			return Manifest{Description: desc, Version: "1"}
		}, RunOptions{Every: 10 * time.Millisecond})
		close(done)
	}()
	waitFor := func(n int32) {
		deadline := time.Now().Add(2 * time.Second)
		for h.manifests.Load() < n && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
	}
	waitFor(1)
	mu.Lock()
	desc = "second"
	mu.Unlock()
	waitFor(2)
	beats := h.beats.Load()
	deadline := time.Now().Add(2 * time.Second)
	for h.beats.Load() < beats+3 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	if got := h.manifests.Load(); got != 2 {
		t.Errorf("manifests = %d, want 2: once at start, once when it changed", got)
	}
}

func TestRunHandsRoomsAgainUntilApplied(t *testing.T) {
	h := newFakeHub(t)
	c := newClient(t, h, testKey)
	var calls atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		c.Run(ctx, func() Manifest { return Manifest{Version: "1"} }, RunOptions{
			Every: 10 * time.Millisecond,
			Rooms: func([]Room) error {
				if calls.Add(1) < 3 {
					return errors.New("database down")
				}
				return nil
			},
		})
		close(done)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for h.beats.Load() < 8 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	if got := calls.Load(); got != 3 {
		t.Errorf("Rooms called %d times, want 3: twice failing, then once applied and not again while unchanged", got)
	}
}

func TestGateRememberAccessOutlivesAnOutage(t *testing.T) {
	h := newFakeHub(t)
	g := newClient(t, h, testKey).NewGate()
	now := time.Now()
	g.now = func() time.Time { return now }
	ctx := context.Background()

	g.RememberAccess("p1", "o1", Access{Active: false})
	h.down.Store(true)
	now = now.Add(5*time.Minute + time.Second)
	if a, stale, _ := g.Session(ctx, "p1", "o1", RoleAdmin); a.Active || !stale {
		t.Fatalf("removed person, Hub down: %+v stale=%v — must stay removed, not fall back to the session's role", a, stale)
	}
}

func TestGateCheckInFlightDoesNotUndoARevoke(t *testing.T) {
	h := newFakeHub(t)
	g := newClient(t, h, testKey).NewGate()
	// The Hub still says active while the check is answered; the app revokes meanwhile.
	h.duringCheck = func() { g.RememberAccess("p1", "o1", Access{Active: false}) }

	a, _, err := g.Session(context.Background(), "p1", "o1", RoleAdmin)
	if err != nil || a.Active {
		t.Fatalf("revoke made during the check must win: %+v err=%v", a, err)
	}
	h.duringCheck = nil
	if a, _, _ = g.Session(context.Background(), "p1", "o1", RoleAdmin); a.Active {
		t.Fatal("the stale answer was cached over the revoke")
	}
}
