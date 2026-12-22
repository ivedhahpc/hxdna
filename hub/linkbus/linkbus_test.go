package linkbus_test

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

	"github.com/ivedhahpc/hxdna/hub/linkbus"
	"github.com/ivedhahpc/hxdna/natsauth"
)

// hub is a NATS server locked by an auth callout that grants each app the links in grants, the
// way the Hub does: user = app slug, password = "key-" + slug.
type hub struct {
	url    string
	mu     sync.Mutex
	grants map[string][]linkbus.Grant
}

func (h *hub) set(user string, g ...linkbus.Grant) {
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

	h := &hub{url: srv.ClientURL(), grants: map[string][]linkbus.Grant{}}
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
		return linkbus.Permissions(user, h.grants[user])
	}})
	if err != nil {
		t.Fatal(err)
	}
	nc.Flush()
	return h
}

func (h *hub) endpoint(user string) linkbus.Endpoint {
	return linkbus.Endpoint{URL: h.url, User: user, Password: "key-" + user}
}

func waitConnected(t *testing.T, b *linkbus.Bus) {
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

// echo answers with what it received, and the link it came in on.
func echo(who string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, _ := linkbus.LinkID(r.Context())
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Who", who)
		w.WriteHeader(http.StatusCreated)
		fmt.Fprintf(w, "%s %s link=%s auth=%s body=%s", r.Method, r.URL.RequestURI(), id, r.Header.Get("Authorization"), body)
	})
}

func call(t *testing.T, b *linkbus.Bus, linkID, method, url, body string) (*http.Response, string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, method, url, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer x")
	resp, err := (&http.Client{Transport: b.Transport(linkID)}).Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp, string(out), nil
}

func TestCallsBothWaysOnALink(t *testing.T) {
	h := startHub(t)
	h.set("console", linkbus.Grant{LinkID: "L1", Role: linkbus.RoleProvider})
	h.set("provision", linkbus.Grant{LinkID: "L1", Role: linkbus.RoleConsumer})

	console, provision := linkbus.New(t.Logf), linkbus.New(t.Logf)
	t.Cleanup(console.Close)
	t.Cleanup(provision.Close)
	if err := console.Set(h.endpoint("console"), []linkbus.Link{{ID: "L1", Role: linkbus.RoleProvider, Handler: echo("console")}}); err != nil {
		t.Fatal(err)
	}
	if err := provision.Set(h.endpoint("provision"), []linkbus.Link{{ID: "L1", Role: linkbus.RoleConsumer, Handler: echo("provision")}}); err != nil {
		t.Fatal(err)
	}
	waitConnected(t, console)
	waitConnected(t, provision)

	resp, body, err := call(t, provision, "L1", "POST", "http://console/console/work-requests/7/result?x=1", `{"kind":"resolved"}`)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 201 || resp.Header.Get("X-Who") != "console" ||
		body != `POST /console/work-requests/7/result?x=1 link=L1 auth=Bearer x body={"kind":"resolved"}` {
		t.Fatalf("got %d %q %q", resp.StatusCode, resp.Header.Get("X-Who"), body)
	}

	resp, body, err = call(t, console, "L1", "GET", "http://ignored/requests", "")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 201 || !strings.HasPrefix(body, "GET /requests link=L1") {
		t.Fatalf("got %d %q", resp.StatusCode, body)
	}
}

func TestPeerOfflineAndNotLinked(t *testing.T) {
	h := startHub(t)
	h.set("provision", linkbus.Grant{LinkID: "L1", Role: linkbus.RoleConsumer})
	provision := linkbus.New(t.Logf)
	t.Cleanup(provision.Close)
	provision.Set(h.endpoint("provision"), []linkbus.Link{{ID: "L1", Role: linkbus.RoleConsumer}})
	waitConnected(t, provision)

	if _, _, err := call(t, provision, "L1", "GET", "http://x/", ""); !errors.Is(err, linkbus.ErrPeerOffline) {
		t.Fatalf("want ErrPeerOffline, got %v", err)
	}
	if _, _, err := call(t, provision, "L2", "GET", "http://x/", ""); !errors.Is(err, linkbus.ErrNotLinked) {
		t.Fatalf("want ErrNotLinked, got %v", err)
	}
}

// An app can neither take nor make calls on a link the Hub didn't grant it, and a wrong key is
// refused outright.
func TestOnlyGrantedLinks(t *testing.T) {
	h := startHub(t)
	h.set("console", linkbus.Grant{LinkID: "L1", Role: linkbus.RoleProvider})
	h.set("provision", linkbus.Grant{LinkID: "L1", Role: linkbus.RoleConsumer})
	console := linkbus.New(t.Logf)
	t.Cleanup(console.Close)
	console.Set(h.endpoint("console"), []linkbus.Link{{ID: "L1", Role: linkbus.RoleProvider, Handler: echo("console")}})
	waitConnected(t, console)

	// "stranger" has no grants: listening on, or calling, L1 is refused by the server.
	errs := make(chan error, 4)
	nc, err := nats.Connect(h.url, nats.UserInfo("stranger", "key-stranger"), nats.CustomInboxPrefix(linkbus.Inbox("stranger")),
		nats.ErrorHandler(func(_ *nats.Conn, _ *nats.Subscription, err error) { errs <- err }))
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	nc.Subscribe(linkbus.Subject("L1", linkbus.RoleProvider), func(*nats.Msg) {})
	select {
	case err := <-errs:
		if !strings.Contains(strings.ToLower(err.Error()), "permissions violation") {
			t.Fatalf("want a permissions violation, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stranger could listen on another app's link")
	}
	if _, err := nc.Request(linkbus.Subject("L1", linkbus.RoleProvider), []byte("hi"), 500*time.Millisecond); err == nil {
		t.Fatal("stranger could call on another app's link")
	}
	// Nor read another app's replies.
	nc.Subscribe(linkbus.Inbox("console")+".>", func(*nats.Msg) {})
	select {
	case <-errs:
	case <-time.After(2 * time.Second):
		t.Fatal("stranger could read console's inbox")
	}

	// A wrong key never connects.
	bad := linkbus.New(t.Logf)
	t.Cleanup(bad.Close)
	bad.Set(linkbus.Endpoint{URL: h.url, User: "provision", Password: "nope"}, []linkbus.Link{{ID: "L1", Role: linkbus.RoleConsumer}})
	time.Sleep(300 * time.Millisecond)
	if ok, _ := bad.Status(); ok {
		t.Fatal("a wrong key connected")
	}
}

// Revoked in the Hub: the app's next Set reconnects, and its new permissions leave the link out.
func TestRevokeTakesEffectOnSet(t *testing.T) {
	h := startHub(t)
	h.set("console", linkbus.Grant{LinkID: "L1", Role: linkbus.RoleProvider})
	h.set("provision", linkbus.Grant{LinkID: "L1", Role: linkbus.RoleConsumer})
	console, provision := linkbus.New(t.Logf), linkbus.New(t.Logf)
	t.Cleanup(console.Close)
	t.Cleanup(provision.Close)
	console.Set(h.endpoint("console"), []linkbus.Link{{ID: "L1", Role: linkbus.RoleProvider, Handler: echo("console")}})
	provision.Set(h.endpoint("provision"), []linkbus.Link{{ID: "L1", Role: linkbus.RoleConsumer}})
	waitConnected(t, console)
	waitConnected(t, provision)
	if _, _, err := call(t, provision, "L1", "GET", "http://x/", ""); err != nil {
		t.Fatal(err)
	}

	// The Hub revokes L1. Console notices first (its links change) and stops serving it.
	h.set("console")
	h.set("provision")
	console.Set(h.endpoint("console"), nil)
	if _, _, err := call(t, provision, "L1", "GET", "http://x/", ""); err == nil {
		t.Fatal("call answered after the provider dropped the link")
	}
	// Even an app that kept the link on its side can't use it once it reconnects.
	provision.Set(h.endpoint("provision"), []linkbus.Link{{ID: "L1", Role: linkbus.RoleProvider, Handler: echo("p")}})
	waitConnected(t, provision)
	if _, _, err := call(t, provision, "L1", "GET", "http://x/", ""); err == nil {
		t.Fatal("call went through on a revoked link")
	}
}

func TestPermissionsRefuseWildcards(t *testing.T) {
	for _, g := range []linkbus.Grant{{LinkID: "L.1", Role: linkbus.RoleProvider}, {LinkID: "*", Role: linkbus.RoleProvider}, {LinkID: "L1", Role: "admin"}} {
		if _, err := linkbus.Permissions("app", []linkbus.Grant{g}); err == nil {
			t.Fatalf("grant %+v was accepted", g)
		}
	}
	if _, err := linkbus.Permissions("a.b", nil); err == nil {
		t.Fatal("user a.b was accepted")
	}
	p, err := linkbus.Permissions("app", nil)
	if err != nil || len(p.Pub.Allow) == 0 || len(p.Sub.Allow) == 0 {
		t.Fatalf("an app with no links must still have non-empty allow lists (empty means everything): %+v %v", p, err)
	}
}
