package appbus_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"

	"github.com/ivedhahpc/hxdna/hub/appbus"
	"github.com/ivedhahpc/hxdna/natsauth"
)

// hub is a NATS server locked by an auth callout that grants each app the rooms in grants, the
// way the Hub does: user = app slug, password = "key-" + slug.
type hub struct {
	url    string
	mu     sync.Mutex
	grants map[string][]appbus.Grant
}

func (h *hub) set(user string, g ...appbus.Grant) {
	h.mu.Lock()
	h.grants[user] = g
	h.mu.Unlock()
}

func startHub(t *testing.T) *hub {
	t.Helper()
	issuer, _ := nkeys.CreateAccount()
	pub, _ := issuer.PublicKey()
	conf := filepath.Join(t.TempDir(), "nats.conf")
	os.WriteFile(conf, []byte(fmt.Sprintf(`listen: "127.0.0.1:-1"
authorization {
  users: [ { user: hub, password: "hubpw" } ]
  auth_callout { issuer: %s, auth_users: [ hub ] }
}
`, pub)), 0o600)
	opts, err := server.ProcessConfigFile(conf)
	if err != nil {
		t.Fatal(err)
	}
	opts.NoLog, opts.NoSigs = true, true
	srv, err := server.NewServer(opts)
	if err != nil {
		t.Fatal(err)
	}
	go srv.Start()
	if !srv.ReadyForConnections(5 * time.Second) {
		t.Fatal("nats not ready")
	}
	t.Cleanup(srv.Shutdown)

	h := &hub{url: srv.ClientURL(), grants: map[string][]appbus.Grant{}}
	nc, err := nats.Connect(h.url, nats.UserInfo("hub", "hubpw"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	_, err = natsauth.Serve(nc, natsauth.Config{Issuer: issuer, Authorize: func(_ context.Context, user, password string) (jwt.Permissions, error) {
		if password != "key-"+user {
			return jwt.Permissions{}, errors.New("wrong key")
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		return appbus.Permissions(user, h.grants[user])
	}})
	if err != nil {
		t.Fatal(err)
	}
	nc.Flush()
	return h
}

func (h *hub) endpoint(user string) appbus.Endpoint {
	return appbus.Endpoint{URL: h.url, User: user, Password: "key-" + user}
}

var reqs = appbus.Room{Interface: "app-requests", Version: 1}

func provider(r appbus.Room) appbus.Grant { return appbus.Grant{Room: r, Role: appbus.RoleProvider} }
func consumer(r appbus.Room) appbus.Grant { return appbus.Grant{Room: r, Role: appbus.RoleConsumer} }

func member(g appbus.Grant, h http.Handler) appbus.Membership {
	return appbus.Membership{Room: g.Room, Role: g.Role, Handler: h}
}

func waitConnected(t *testing.T, b *appbus.Bus) {
	t.Helper()
	for i := 0; i < 100; i++ {
		if ok, _ := b.Status(); ok {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	_, err := b.Status()
	t.Fatalf("bus never connected: %v", err)
}

// echo answers with what it received, and who called in which room.
func echo(who string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, _ := appbus.CallerOf(r.Context())
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Who", who)
		w.WriteHeader(http.StatusCreated)
		fmt.Fprintf(w, "%s %s from=%s room=%s auth=%s body=%s", r.Method, r.URL.RequestURI(), c.App, c.Room, r.Header.Get("Authorization"), body)
	})
}

func call(t *testing.T, b *appbus.Bus, room appbus.Room, to, method, url, body string) (*http.Response, string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, method, url, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer x")
	resp, err := (&http.Client{Transport: b.Transport(room, to)}).Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp, string(out), nil
}

func TestCallsBothWaysInARoom(t *testing.T) {
	h := startHub(t)
	h.set("console", provider(reqs))
	h.set("provision", consumer(reqs))

	console, provision := appbus.New(t.Logf), appbus.New(t.Logf)
	t.Cleanup(console.Close)
	t.Cleanup(provision.Close)
	if err := console.Set(h.endpoint("console"), []appbus.Membership{member(provider(reqs), echo("console"))}); err != nil {
		t.Fatal(err)
	}
	if err := provision.Set(h.endpoint("provision"), []appbus.Membership{member(consumer(reqs), echo("provision"))}); err != nil {
		t.Fatal(err)
	}
	waitConnected(t, console)
	waitConnected(t, provision)

	resp, body, err := call(t, provision, reqs, "console", "POST", "http://console/console/work-requests/7/result?x=1", `{"kind":"resolved"}`)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 201 || resp.Header.Get("X-Who") != "console" ||
		body != `POST /console/work-requests/7/result?x=1 from=provision room=app-requests v1 auth=Bearer x body={"kind":"resolved"}` {
		t.Fatalf("got %d %q %q", resp.StatusCode, resp.Header.Get("X-Who"), body)
	}

	resp, body, err = call(t, console, reqs, "provision", "GET", "http://ignored/requests", "")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 201 || !strings.HasPrefix(body, "GET /requests from=console room=app-requests v1") {
		t.Fatalf("got %d %q", resp.StatusCode, body)
	}
}

// One provider, two consumers: each consumer reaches the provider, the provider reaches each by
// name, and the two consumers can't call each other.
func TestARoomWithManyMembers(t *testing.T) {
	h := startHub(t)
	h.set("console", provider(reqs))
	h.set("provision", consumer(reqs))
	h.set("network", consumer(reqs))
	console, provision, network := appbus.New(t.Logf), appbus.New(t.Logf), appbus.New(t.Logf)
	for _, b := range []*appbus.Bus{console, provision, network} {
		t.Cleanup(b.Close)
	}
	console.Set(h.endpoint("console"), []appbus.Membership{member(provider(reqs), echo("console"))})
	provision.Set(h.endpoint("provision"), []appbus.Membership{member(consumer(reqs), echo("provision"))})
	network.Set(h.endpoint("network"), []appbus.Membership{member(consumer(reqs), echo("network"))})
	for _, b := range []*appbus.Bus{console, provision, network} {
		waitConnected(t, b)
	}

	for _, who := range []string{"provision", "network"} {
		_, body, err := call(t, console, reqs, who, "GET", "http://x/requests", "")
		if err != nil || !strings.Contains(body, "from=console") {
			t.Fatalf("console → %s: %q %v", who, body, err)
		}
	}
	_, body, err := call(t, network, reqs, "console", "GET", "http://x/", "")
	if err != nil || !strings.Contains(body, "from=network") {
		t.Fatalf("network → console: %q %v", body, err)
	}
	if _, _, err := call(t, network, reqs, "provision", "GET", "http://x/", ""); err == nil {
		t.Fatal("a consumer reached another consumer")
	}
}

func TestPeerOfflineAndNotInRoom(t *testing.T) {
	h := startHub(t)
	h.set("provision", consumer(reqs))
	provision := appbus.New(t.Logf)
	t.Cleanup(provision.Close)
	provision.Set(h.endpoint("provision"), []appbus.Membership{member(consumer(reqs), nil)})
	waitConnected(t, provision)

	if _, _, err := call(t, provision, reqs, "console", "GET", "http://x/", ""); !errors.Is(err, appbus.ErrPeerOffline) {
		t.Fatalf("want ErrPeerOffline, got %v", err)
	}
	other := appbus.Room{Interface: "node-events", Version: 1}
	if _, _, err := call(t, provision, other, "console", "GET", "http://x/", ""); !errors.Is(err, appbus.ErrNotInRoom) {
		t.Fatalf("want ErrNotInRoom, got %v", err)
	}
}

// An app can neither take nor make calls in a room the Hub didn't grant it, nor send under
// another app's name, and a wrong key is refused outright.
func TestOnlyGrantedRooms(t *testing.T) {
	h := startHub(t)
	h.set("console", provider(reqs))
	h.set("provision", consumer(reqs))
	console := appbus.New(t.Logf)
	t.Cleanup(console.Close)
	console.Set(h.endpoint("console"), []appbus.Membership{member(provider(reqs), echo("console"))})
	waitConnected(t, console)

	// "stranger" has no grants: listening in, or calling into, the room is refused by the server.
	errs := make(chan error, 4)
	nc, err := nats.Connect(h.url, nats.UserInfo("stranger", "key-stranger"), nats.CustomInboxPrefix(appbus.Inbox("stranger")),
		nats.ErrorHandler(func(_ *nats.Conn, _ *nats.Subscription, err error) { errs <- err }))
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	nc.Subscribe(appbus.Subject(reqs, appbus.RoleProvider, "console", "*"), func(*nats.Msg) {})
	select {
	case err := <-errs:
		if !strings.Contains(strings.ToLower(err.Error()), "permissions violation") {
			t.Fatalf("want a permissions violation, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stranger could listen in another app's room")
	}
	if _, err := nc.Request(appbus.Subject(reqs, appbus.RoleProvider, "console", "stranger"), []byte("hi"), 500*time.Millisecond); err == nil {
		t.Fatal("stranger could call into a room it isn't in")
	}
	// Nor read another app's replies.
	nc.Subscribe(appbus.Inbox("console")+".>", func(*nats.Msg) {})
	select {
	case <-errs:
	case <-time.After(2 * time.Second):
		t.Fatal("stranger could read console's inbox")
	}

	// A member can't send under another member's name.
	pc, err := nats.Connect(h.url, nats.UserInfo("provision", "key-provision"), nats.CustomInboxPrefix(appbus.Inbox("provision")))
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	if _, err := pc.Request(appbus.Subject(reqs, appbus.RoleProvider, "console", "network"), []byte("hi"), 500*time.Millisecond); err == nil {
		t.Fatal("provision could call console as network")
	}

	// A wrong key never connects.
	bad := appbus.New(t.Logf)
	t.Cleanup(bad.Close)
	bad.Set(appbus.Endpoint{URL: h.url, User: "provision", Password: "nope"}, []appbus.Membership{member(consumer(reqs), nil)})
	time.Sleep(300 * time.Millisecond)
	if ok, _ := bad.Status(); ok {
		t.Fatal("a wrong key connected")
	}
}

// Revoked in the Hub: the app's next Set reconnects, and its new permissions leave the room out.
func TestRevokeTakesEffectOnSet(t *testing.T) {
	h := startHub(t)
	h.set("console", provider(reqs))
	h.set("provision", consumer(reqs))
	console, provision := appbus.New(t.Logf), appbus.New(t.Logf)
	t.Cleanup(console.Close)
	t.Cleanup(provision.Close)
	console.Set(h.endpoint("console"), []appbus.Membership{member(provider(reqs), echo("console"))})
	provision.Set(h.endpoint("provision"), []appbus.Membership{member(consumer(reqs), nil)})
	waitConnected(t, console)
	waitConnected(t, provision)
	if _, _, err := call(t, provision, reqs, "console", "GET", "http://x/", ""); err != nil {
		t.Fatal(err)
	}

	// The Hub revokes provision's role. Its next Set reconnects without the room's permissions.
	h.set("provision")
	provision.Set(h.endpoint("provision"), []appbus.Membership{member(provider(reqs), echo("p"))})
	waitConnected(t, provision)
	if _, _, err := call(t, provision, reqs, "console", "GET", "http://x/", ""); err == nil {
		t.Fatal("call went through after the role was revoked")
	}
}

func TestPermissionsRefuseWildcards(t *testing.T) {
	for _, g := range []appbus.Grant{
		{Room: appbus.Room{Interface: "a.b", Version: 1}, Role: appbus.RoleProvider},
		{Room: appbus.Room{Interface: "*", Version: 1}, Role: appbus.RoleProvider},
		{Room: appbus.Room{Interface: "x", Version: 0}, Role: appbus.RoleProvider},
		{Room: reqs, Role: "admin"},
	} {
		if _, err := appbus.Permissions("app", []appbus.Grant{g}); err == nil {
			t.Fatalf("grant %+v was accepted", g)
		}
	}
	if _, err := appbus.Permissions("a.b", nil); err == nil {
		t.Fatal("user a.b was accepted")
	}
	p, err := appbus.Permissions("app", nil)
	if err != nil || len(p.Pub.Allow) == 0 || len(p.Sub.Allow) == 0 {
		t.Fatalf("an app in no rooms must still have non-empty allow lists (empty means everything): %+v %v", p, err)
	}
}
