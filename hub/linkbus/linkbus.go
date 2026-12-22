// Package linkbus carries HTTP calls between two linked apps over the Hub's NATS server.
//
// Apps link to each other through the Hub (hxdna/hub/hubapp Links). Each app connects out to the
// Hub's NATS server (hubapp Link.Bus) as its slug, with its Hub key as the password, so an app
// behind a firewall or with no web server of its own can still be linked. The Hub lets each app
// use only its own links' subjects there (Permissions):
//
//	link.<link_id>.provider   calls to the link's provider
//	link.<link_id>.consumer   calls to the link's consumer
//
// One call is one NATS request: the HTTP method, path and headers travel as NATS headers and the
// body as the payload; the reply carries the status, headers and body back. So an app keeps its
// own http.Handler and http.Client: Bus.Set serves the handler on each link, and Bus.Transport
// sends calls down one. A handler learns which link a call came in on from LinkID(r.Context()):
// only this package sets it, so a caller over plain HTTP can never claim to be a linked app.
//
// Replies go to the caller's own inbox (_INBOX.<user>.>), which only it may read.
package linkbus

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats.go"
)

// Roles: which side of a link an app is on (the same words as hubapp RoleProvider/RoleConsumer).
const (
	RoleProvider = "provider"
	RoleConsumer = "consumer"
)

// ReplyWindow is how long a handler has to answer a call. A call waits at most this long.
const ReplyWindow = 2 * time.Minute

// defaultTimeout is how long a call waits when its context has no deadline.
const defaultTimeout = 30 * time.Second

// maxInFlight caps calls served at once.
const maxInFlight = 64

// NATS headers that carry the HTTP request line and status.
const (
	hMethod = "Hub-Method"
	hPath   = "Hub-Path"
	hStatus = "Hub-Status"
)

var (
	// ErrNotLinked: no link with that ID is set on the Bus.
	ErrNotLinked = errors.New("linkbus: not linked")
	// ErrPeerOffline: the other app isn't connected to the Hub's NATS server right now.
	ErrPeerOffline = errors.New("linkbus: the other app isn't connected")
)

// Subject is where calls to the app on role's side of link go.
func Subject(linkID, role string) string { return "link." + linkID + "." + role }

// Inbox is the prefix of user's reply subjects.
func Inbox(user string) string { return "_INBOX." + user }

// Other is the other side's role.
func Other(role string) string {
	if role == RoleProvider {
		return RoleConsumer
	}
	return RoleProvider
}

// Grant is one link an app may use, on its own side (Role).
type Grant struct {
	LinkID string
	Role   string
}

// validToken reports whether s is one plain subject token: in a permission subject, ".", "*"
// or ">" would widen what it allows.
func validToken(s string) bool {
	return s != "" && !strings.ContainsAny(s, ". *>\t\r\n")
}

// Permissions is everything user may use on the Hub's NATS server: take calls on its side of each
// granted link, make calls to the other side, read its own inbox, and answer each call it took
// once within ReplyWindow. For the Hub's auth callout.
func Permissions(user string, grants []Grant) (jwt.Permissions, error) {
	var p jwt.Permissions
	if !validToken(user) {
		return p, fmt.Errorf("user %q is not a plain subject token", user)
	}
	// Never an empty allow list: NATS reads that as "allow everything".
	p.Sub.Allow.Add(Inbox(user) + ".>")
	p.Pub.Allow.Add(Inbox(user) + ".>")
	for _, g := range grants {
		if !validToken(g.LinkID) || (g.Role != RoleProvider && g.Role != RoleConsumer) {
			return p, fmt.Errorf("bad grant %+v", g)
		}
		p.Sub.Allow.Add(Subject(g.LinkID, g.Role))
		p.Pub.Allow.Add(Subject(g.LinkID, Other(g.Role)))
	}
	p.Resp = &jwt.ResponsePermission{MaxMsgs: 1, Expires: ReplyWindow}
	return p, nil
}

// Endpoint is the Hub's NATS server and how this app signs in to it.
type Endpoint struct {
	URL   string
	CAPEM string // empty for a public certificate
	User  string
	// Password is the app's Hub key.
	Password string
}

// Link is one of this app's links on the Bus.
type Link struct {
	ID string
	// Role is this app's side: RoleProvider or RoleConsumer.
	Role string
	// Handler serves the calls the other app makes on this link; nil when it makes none.
	Handler http.Handler
}

type linkKey struct{}

// LinkID is the link a call came in on, set on the request's context for a Link's Handler.
func LinkID(ctx context.Context) (string, bool) {
	id, ok := ctx.Value(linkKey{}).(string)
	return id, ok
}

// Bus is this app's connection to the Hub's NATS server, serving its links. Safe for concurrent
// use. The zero value is not usable: use New.
type Bus struct {
	logf func(string, ...any)
	sem  chan struct{}

	mu    sync.Mutex
	nc    *nats.Conn
	ep    Endpoint
	links map[string]Link
	err   error // the last connection error, for Status
}

// New makes a Bus with no links. logf receives connection events; nil discards them.
func New(logf func(string, ...any)) *Bus {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &Bus{logf: logf, sem: make(chan struct{}, maxInFlight), links: map[string]Link{}}
}

// Set makes links the Bus's links, at ep. Call it whenever the app's links change (hubapp
// RunOptions.Links). A change of endpoint or of the links reconnects, so the Hub's NATS server
// hands this app the permissions of its new links. With no links it disconnects.
func (b *Bus) Set(ep Endpoint, links []Link) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	next := map[string]Link{}
	for _, l := range links {
		if !validToken(l.ID) || (l.Role != RoleProvider && l.Role != RoleConsumer) {
			return fmt.Errorf("linkbus: bad link %q (%s)", l.ID, l.Role)
		}
		next[l.ID] = l
	}
	if b.nc != nil && ep == b.ep && sameLinks(b.links, next) {
		b.links = next // handlers may be new
		return nil
	}
	if b.nc != nil {
		b.nc.Close()
		b.nc = nil
	}
	b.ep, b.links, b.err = ep, next, nil
	if len(next) == 0 {
		return nil
	}
	if !validToken(ep.User) || ep.Password == "" || ep.URL == "" {
		return errors.New("linkbus: the bus needs a URL, a user and a password")
	}

	opts := []nats.Option{
		nats.Name(ep.User),
		nats.UserInfo(ep.User, ep.Password),
		nats.CustomInboxPrefix(Inbox(ep.User)),
		nats.RetryOnFailedConnect(true),
		nats.MaxReconnects(-1),
		nats.ReconnectWait(2 * time.Second),
		nats.DisconnectErrHandler(func(_ *nats.Conn, err error) {
			if err != nil {
				b.setErr(err)
				b.logf("linkbus: disconnected from the Hub's NATS server: %v", err)
			}
		}),
		nats.ReconnectHandler(func(*nats.Conn) {
			b.setErr(nil)
			b.logf("linkbus: reconnected to the Hub's NATS server")
		}),
		nats.ConnectHandler(func(*nats.Conn) {
			b.setErr(nil)
			b.logf("linkbus: connected to the Hub's NATS server at %s", ep.URL)
		}),
		nats.ErrorHandler(func(_ *nats.Conn, _ *nats.Subscription, err error) {
			b.setErr(err)
			b.logf("linkbus: %v", err)
		}),
	}
	if strings.TrimSpace(ep.CAPEM) != "" {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM([]byte(ep.CAPEM)) {
			return errors.New("linkbus: no certificate found in the bus CA")
		}
		opts = append(opts, nats.Secure(&tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}))
	}
	nc, err := nats.Connect(ep.URL, opts...)
	if err != nil {
		return fmt.Errorf("linkbus: connect %s: %w", ep.URL, err)
	}
	for _, l := range next {
		if l.Handler == nil {
			continue
		}
		id := l.ID
		if _, err := nc.QueueSubscribe(Subject(id, l.Role), "app", func(m *nats.Msg) { b.serve(id, m) }); err != nil {
			nc.Close()
			return fmt.Errorf("linkbus: listen on link %s: %w", id, err)
		}
	}
	b.nc = nc
	return nil
}

func sameLinks(a, b map[string]Link) bool {
	if len(a) != len(b) {
		return false
	}
	for id, x := range a {
		y, ok := b[id]
		if !ok || x.Role != y.Role || (x.Handler == nil) != (y.Handler == nil) {
			return false
		}
	}
	return true
}

func (b *Bus) setErr(err error) {
	b.mu.Lock()
	b.err = err
	b.mu.Unlock()
}

// Status says whether the Bus is connected; when it isn't, err says why (nil while it has no
// links, or before its first connection attempt ends).
func (b *Bus) Status() (connected bool, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.nc == nil {
		return false, nil
	}
	if b.nc.IsConnected() {
		return true, nil
	}
	if b.err != nil {
		return false, b.err
	}
	return false, errors.New("not connected yet")
}

// Close disconnects. The Bus can be Set again.
func (b *Bus) Close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.nc != nil {
		b.nc.Close()
		b.nc = nil
	}
	b.links = map[string]Link{}
}

func (b *Bus) handler(linkID string) http.Handler {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.links[linkID].Handler
}

// serve answers one call on linkID with the link's handler.
func (b *Bus) serve(linkID string, m *nats.Msg) {
	if m.Reply == "" {
		return
	}
	h := b.handler(linkID)
	if h == nil {
		return
	}
	b.sem <- struct{}{}
	go func() {
		defer func() { <-b.sem }()
		ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), linkKey{}, linkID), ReplyWindow)
		defer cancel()
		w := &writer{h: http.Header{}}
		req, err := request(ctx, linkID, m)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
		} else {
			func() {
				defer func() {
					if r := recover(); r != nil {
						b.logf("linkbus: handler panic on link %s: %v", linkID, r)
						w.h, w.body = http.Header{}, bytes.Buffer{}
						w.status = 0
						http.Error(w, "internal error", http.StatusInternalServerError)
					}
				}()
				h.ServeHTTP(w, req)
			}()
		}
		reply := nats.NewMsg(m.Reply)
		reply.Header = nats.Header{}
		for k, vs := range w.h {
			reply.Header[k] = vs
		}
		if w.status == 0 {
			w.status = http.StatusOK
		}
		reply.Header.Set(hStatus, strconv.Itoa(w.status))
		reply.Data = w.body.Bytes()
		if err := m.RespondMsg(reply); err != nil {
			b.logf("linkbus: reply on link %s: %v", linkID, err)
		}
	}()
}

// request turns a call into the *http.Request a handler serves.
func request(ctx context.Context, linkID string, m *nats.Msg) (*http.Request, error) {
	method, path := m.Header.Get(hMethod), m.Header.Get(hPath)
	if method == "" || !strings.HasPrefix(path, "/") {
		return nil, errors.New("linkbus: a call needs a method and a path")
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://link"+path, bytes.NewReader(m.Data))
	if err != nil {
		return nil, err
	}
	for k, vs := range m.Header {
		if k == hMethod || k == hPath || k == hStatus {
			continue
		}
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	req.ContentLength = int64(len(m.Data))
	req.RemoteAddr = "link:" + linkID
	return req, nil
}

// writer collects a handler's response.
type writer struct {
	h      http.Header
	status int
	body   bytes.Buffer
}

func (w *writer) Header() http.Header { return w.h }
func (w *writer) WriteHeader(s int) {
	if w.status == 0 {
		w.status = s
	}
}
func (w *writer) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.body.Write(p)
}

// Transport sends HTTP calls to the other app on linkID. Use it as an http.Client's Transport;
// the host in the URL is ignored. The call's context deadline is how long it waits (30 s when it
// has none, at most ReplyWindow). ErrPeerOffline when the other app isn't connected.
func (b *Bus) Transport(linkID string) http.RoundTripper { return transport{b: b, linkID: linkID} }

type transport struct {
	b      *Bus
	linkID string
}

func (t transport) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		var err error
		body, err = io.ReadAll(r.Body)
		r.Body.Close()
		if err != nil {
			return nil, err
		}
	}
	t.b.mu.Lock()
	nc, l, ok := t.b.nc, t.b.links[t.linkID], t.b.links[t.linkID].ID != ""
	t.b.mu.Unlock()
	if nc == nil || !ok {
		return nil, ErrNotLinked
	}
	if max := nc.MaxPayload(); max > 0 && int64(len(body)) > max {
		return nil, fmt.Errorf("linkbus: body of %d bytes is over the server's %d", len(body), max)
	}

	m := nats.NewMsg(Subject(t.linkID, Other(l.Role)))
	m.Header = nats.Header{}
	for k, vs := range r.Header {
		if k == hMethod || k == hPath || k == hStatus {
			continue
		}
		m.Header[k] = slices.Clone(vs)
	}
	m.Header.Set(hMethod, r.Method)
	m.Header.Set(hPath, r.URL.RequestURI())
	m.Data = body

	ctx := r.Context()
	if d, ok := ctx.Deadline(); !ok || time.Until(d) > ReplyWindow {
		wait := defaultTimeout
		if ok {
			wait = ReplyWindow
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, wait)
		defer cancel()
	}
	resp, err := nc.RequestMsgWithContext(ctx, m)
	if errors.Is(err, nats.ErrNoResponders) {
		return nil, ErrPeerOffline
	}
	if err != nil {
		return nil, fmt.Errorf("linkbus: call on link %s: %w", t.linkID, err)
	}
	status, err := strconv.Atoi(resp.Header.Get(hStatus))
	if err != nil || status < 100 {
		return nil, fmt.Errorf("linkbus: reply on link %s has no status", t.linkID)
	}
	h := http.Header{}
	for k, vs := range resp.Header {
		if k == hStatus {
			continue
		}
		for _, v := range vs {
			h.Add(k, v)
		}
	}
	return &http.Response{
		Status:        fmt.Sprintf("%d %s", status, http.StatusText(status)),
		StatusCode:    status,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        h,
		Body:          io.NopCloser(bytes.NewReader(resp.Data)),
		ContentLength: int64(len(resp.Data)),
		Request:       r,
	}, nil
}
