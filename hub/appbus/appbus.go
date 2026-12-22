// Package appbus carries HTTP calls between apps in the same room, over the Hub's NATS server.
//
// A room is one interface at one version, e.g. app-requests v1 (hxdna/hub/hubapp Rooms). An app
// is in a room on one side: it provides the interface, or it uses it. Each app connects out to the
// Hub's NATS server as its slug, with its Hub key as the password, so an app behind a firewall or
// with no web server of its own can still take part. The Hub lets each app use only the rooms it
// was approved into, on its own side (Permissions):
//
//	room.<interface>.v<version>.<to-role>.<to-app>.<from-app>
//
// An app takes calls on room.I.vN.<its role>.<its slug>.* and may send to room.I.vN.<other
// role>.*.<its slug>: only to the other side, and always under its own name. So whoever answers
// knows for sure who called (Caller), and two apps on the same side can't call each other.
//
// One call is one NATS request: the HTTP method, path and headers travel as NATS headers and the
// body as the payload; the reply carries the status, headers and body back. So an app keeps its
// own http.Handler and http.Client: Bus.Set serves the handler in each room, and Bus.Transport
// sends calls to one app there. A handler learns who called from Caller(r.Context()): only this
// package sets it, so a caller over plain HTTP can never claim to be an app in the room.
//
// Replies go to the caller's own inbox (_INBOX.<user>.>), which only it may read.
package appbus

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

// Roles: which side of a room an app is on (the same words as hubapp RoleProvider/RoleConsumer).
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
	// ErrNotInRoom: this app isn't in that room on the Bus.
	ErrNotInRoom = errors.New("appbus: not in that room")
	// ErrPeerOffline: the other app isn't connected to the Hub's NATS server right now, or isn't
	// in the room on the other side.
	ErrPeerOffline = errors.New("appbus: the other app isn't connected")
)

// Room is one interface at one version, as the bus names it.
type Room struct {
	Interface string
	Version   int
}

// String is the room as people read it: "app-requests v1".
func (r Room) String() string { return fmt.Sprintf("%s v%d", r.Interface, r.Version) }

func (r Room) prefix() string { return "room." + r.Interface + ".v" + strconv.Itoa(r.Version) }

// Subject is where a call from app from to app to, on role's side of room, goes.
func Subject(r Room, role, to, from string) string {
	return r.prefix() + "." + role + "." + to + "." + from
}

// Inbox is the prefix of user's reply subjects.
func Inbox(user string) string { return "_INBOX." + user }

// Other is the other side's role.
func Other(role string) string {
	if role == RoleProvider {
		return RoleConsumer
	}
	return RoleProvider
}

// Grant is one room an app may use, on its own side (Role).
type Grant struct {
	Room Room
	Role string
}

// validToken reports whether s is one plain subject token: in a permission subject, ".", "*"
// or ">" would widen what it allows.
func validToken(s string) bool {
	return s != "" && !strings.ContainsAny(s, ". *>\t\r\n")
}

func validRoom(r Room) bool { return validToken(r.Interface) && r.Version >= 1 }

func validRole(role string) bool { return role == RoleProvider || role == RoleConsumer }

// Permissions is everything user may use on the Hub's NATS server: take calls on its side of each
// granted room, send calls to the other side there under its own name, read its own inbox, and
// answer each call it took once within ReplyWindow. For the Hub's auth callout.
func Permissions(user string, grants []Grant) (jwt.Permissions, error) {
	var p jwt.Permissions
	if !validToken(user) {
		return p, fmt.Errorf("user %q is not a plain subject token", user)
	}
	// Never an empty allow list: NATS reads that as "allow everything".
	p.Sub.Allow.Add(Inbox(user) + ".>")
	p.Pub.Allow.Add(Inbox(user) + ".>")
	for _, g := range grants {
		if !validRoom(g.Room) || !validRole(g.Role) {
			return p, fmt.Errorf("bad grant %+v", g)
		}
		p.Sub.Allow.Add(Subject(g.Room, g.Role, user, "*"))
		p.Pub.Allow.Add(Subject(g.Room, Other(g.Role), "*", user))
	}
	p.Resp = &jwt.ResponsePermission{MaxMsgs: 1, Expires: ReplyWindow}
	return p, nil
}

// Endpoint is the Hub's NATS server and how this app signs in to it.
type Endpoint struct {
	URL   string
	CAPEM string // empty for a public certificate
	// User is this app's slug: its name on the bus.
	User string
	// Password is the app's Hub key.
	Password string
}

// Membership is one room this app is in on the Bus.
type Membership struct {
	Room Room
	// Role is this app's side: RoleProvider or RoleConsumer.
	Role string
	// Handler serves the calls the other side makes in this room; nil when it makes none.
	Handler http.Handler
}

// Caller is who made a call: the app (its slug) and the room it called in.
type Caller struct {
	Room Room
	App  string
}

type callerKey struct{}

// CallerOf is who made the call a Membership's Handler is serving.
func CallerOf(ctx context.Context) (Caller, bool) {
	c, ok := ctx.Value(callerKey{}).(Caller)
	return c, ok
}

// Bus is this app's connection to the Hub's NATS server, serving its rooms. Safe for concurrent
// use. The zero value is not usable: use New.
type Bus struct {
	logf func(string, ...any)
	sem  chan struct{}

	mu    sync.Mutex
	nc    *nats.Conn
	ep    Endpoint
	rooms map[Room]Membership
	err   error // the last connection error, for Status
}

// New makes a Bus in no rooms. logf receives connection events; nil discards them.
func New(logf func(string, ...any)) *Bus {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &Bus{logf: logf, sem: make(chan struct{}, maxInFlight), rooms: map[Room]Membership{}}
}

// Set makes rooms the Bus's rooms, at ep. Call it whenever the app's rooms change (hubapp
// RunOptions.Rooms). A change of endpoint, of a room or of a role reconnects, so the Hub's NATS
// server hands this app its new permissions. In no rooms it disconnects. Who else is in a room
// doesn't matter here: an app joining or leaving the other side needs no reconnect.
func (b *Bus) Set(ep Endpoint, rooms []Membership) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	next := map[Room]Membership{}
	for _, m := range rooms {
		if !validRoom(m.Room) || !validRole(m.Role) {
			return fmt.Errorf("appbus: bad room %q (%s)", m.Room, m.Role)
		}
		next[m.Room] = m
	}
	if b.nc != nil && ep == b.ep && sameRooms(b.rooms, next) {
		b.rooms = next // handlers may be new
		return nil
	}
	if b.nc != nil {
		b.nc.Close()
		b.nc = nil
	}
	b.ep, b.rooms, b.err = ep, next, nil
	if len(next) == 0 {
		return nil
	}
	if !validToken(ep.User) || ep.Password == "" || ep.URL == "" {
		return errors.New("appbus: the bus needs a URL, a user and a password")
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
				b.logf("appbus: disconnected from the Hub's NATS server: %v", err)
			}
		}),
		nats.ReconnectHandler(func(*nats.Conn) {
			b.setErr(nil)
			b.logf("appbus: reconnected to the Hub's NATS server")
		}),
		nats.ConnectHandler(func(*nats.Conn) {
			b.setErr(nil)
			b.logf("appbus: connected to the Hub's NATS server at %s", ep.URL)
		}),
		nats.ErrorHandler(func(_ *nats.Conn, _ *nats.Subscription, err error) {
			b.setErr(err)
			b.logf("appbus: %v", err)
		}),
	}
	if strings.TrimSpace(ep.CAPEM) != "" {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM([]byte(ep.CAPEM)) {
			return errors.New("appbus: no certificate found in the bus CA")
		}
		opts = append(opts, nats.Secure(&tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}))
	}
	nc, err := nats.Connect(ep.URL, opts...)
	if err != nil {
		return fmt.Errorf("appbus: connect %s: %w", ep.URL, err)
	}
	for _, m := range next {
		if m.Handler == nil {
			continue
		}
		room := m.Room
		if _, err := nc.QueueSubscribe(Subject(room, m.Role, ep.User, "*"), "app", func(msg *nats.Msg) { b.serve(room, msg) }); err != nil {
			nc.Close()
			return fmt.Errorf("appbus: listen in room %s: %w", room, err)
		}
	}
	b.nc = nc
	return nil
}

func sameRooms(a, b map[Room]Membership) bool {
	if len(a) != len(b) {
		return false
	}
	for r, x := range a {
		y, ok := b[r]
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

// Status says whether the Bus is connected; when it isn't, err says why (nil while it's in no
// rooms, or before its first connection attempt ends).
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
	b.rooms = map[Room]Membership{}
}

func (b *Bus) handler(r Room) http.Handler {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.rooms[r].Handler
}

// serve answers one call in room with the room's handler. The caller is the subject's last
// token: the NATS server lets an app send only under its own name.
func (b *Bus) serve(room Room, m *nats.Msg) {
	if m.Reply == "" {
		return
	}
	h := b.handler(room)
	if h == nil {
		return
	}
	from := m.Subject[strings.LastIndexByte(m.Subject, '.')+1:]
	b.sem <- struct{}{}
	go func() {
		defer func() { <-b.sem }()
		caller := Caller{Room: room, App: from}
		ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), callerKey{}, caller), ReplyWindow)
		defer cancel()
		w := &writer{h: http.Header{}}
		req, err := request(ctx, caller, m)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
		} else {
			func() {
				defer func() {
					if r := recover(); r != nil {
						b.logf("appbus: handler panic in room %s (from %s): %v", room, from, r)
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
			b.logf("appbus: reply in room %s (to %s): %v", room, from, err)
		}
	}()
}

// request turns a call into the *http.Request a handler serves.
func request(ctx context.Context, c Caller, m *nats.Msg) (*http.Request, error) {
	method, path := m.Header.Get(hMethod), m.Header.Get(hPath)
	if method == "" || !strings.HasPrefix(path, "/") {
		return nil, errors.New("appbus: a call needs a method and a path")
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://"+c.App+path, bytes.NewReader(m.Data))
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
	req.RemoteAddr = "appbus:" + c.App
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

// Transport sends HTTP calls to app to (its slug), on the other side of room. Use it as an
// http.Client's Transport; the host in the URL is ignored. The call's context deadline is how
// long it waits (30 s when it has none, at most ReplyWindow). ErrPeerOffline when that app isn't
// connected, or isn't in the room on the other side.
func (b *Bus) Transport(room Room, to string) http.RoundTripper {
	return transport{b: b, room: room, to: to}
}

type transport struct {
	b    *Bus
	room Room
	to   string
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
	nc, me := t.b.nc, t.b.ep.User
	m, ok := t.b.rooms[t.room]
	t.b.mu.Unlock()
	if nc == nil || !ok {
		return nil, ErrNotInRoom
	}
	if !validToken(t.to) {
		return nil, fmt.Errorf("appbus: %q is not an app slug", t.to)
	}
	if max := nc.MaxPayload(); max > 0 && int64(len(body)) > max {
		return nil, fmt.Errorf("appbus: body of %d bytes is over the server's %d", len(body), max)
	}

	msg := nats.NewMsg(Subject(t.room, Other(m.Role), t.to, me))
	msg.Header = nats.Header{}
	for k, vs := range r.Header {
		if k == hMethod || k == hPath || k == hStatus {
			continue
		}
		msg.Header[k] = slices.Clone(vs)
	}
	msg.Header.Set(hMethod, r.Method)
	msg.Header.Set(hPath, r.URL.RequestURI())
	msg.Data = body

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
	resp, err := nc.RequestMsgWithContext(ctx, msg)
	if errors.Is(err, nats.ErrNoResponders) {
		return nil, ErrPeerOffline
	}
	if err != nil {
		return nil, fmt.Errorf("appbus: call to %s in room %s: %w", t.to, t.room, err)
	}
	status, err := strconv.Atoi(resp.Header.Get(hStatus))
	if err != nil || status < 100 {
		return nil, fmt.Errorf("appbus: reply from %s in room %s has no status", t.to, t.room)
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
