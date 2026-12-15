package hubapp

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"sync"
	"time"
)

// Gate answers, on each request, "may this person still use the app?" — asking the Hub at most
// every 5 minutes per person (contract rule 4), and "who is this API token?" — at most every
// 60 s per token. One Gate per app process; safe for concurrent use.
type Gate struct {
	c        *Client
	every    time.Duration
	tokenTTL time.Duration
	now      func() time.Time

	mu       sync.Mutex
	sessions map[sessionKey]*sessionEntry
	tokens   map[[32]byte]*tokenEntry
}

type sessionKey struct{ person, org string }

type sessionEntry struct {
	access    Access
	checkedAt time.Time
}

type tokenEntry struct {
	identity  *TokenIdentity // nil = the Hub said not found
	checkedAt time.Time
}

const (
	defaultCheckEvery = 5 * time.Minute
	defaultTokenTTL   = 60 * time.Second
	// Entries untouched this long are dropped (longer than any session).
	forgetAfter = 24 * time.Hour
	pruneAbove  = 10000
)

// NewGate returns a Gate that re-checks a person at most every 5 minutes and caches a token's
// answer for 60 s.
func (c *Client) NewGate() *Gate {
	return &Gate{
		c:        c,
		every:    defaultCheckEvery,
		tokenTTL: defaultTokenTTL,
		now:      time.Now,
		sessions: map[sessionKey]*sessionEntry{},
		tokens:   map[[32]byte]*tokenEntry{},
	}
}

// Remember records a fresh sign-in, so the next 5 minutes need no Hub call.
func (g *Gate) Remember(s *SignIn) {
	if s == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.sessions[sessionKey{s.Person.ID, s.Organization.ID}] = &sessionEntry{
		access:    Access{Active: true, Role: s.Role},
		checkedAt: g.now(),
	}
}

// RememberAccess records an answer the app just got from the Hub itself — after SetPersonRole
// (Active, the new role) or RemovePerson (not Active) — so it applies at once, and a Hub outage
// right after can't fall back to the role the person signed in with. Use it, not Forget, after
// changing someone's access.
func (g *Gate) RememberAccess(personID, organizationID string, a Access) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.sessions[sessionKey{personID, organizationID}] = &sessionEntry{access: a, checkedAt: g.now()}
}

// Session says whether a signed-in person may still use the app, and with which role — use the
// returned role, not the one in your session, so a role change takes effect.
//
// It asks the Hub only when the last answer is older than 5 minutes. When the Hub can't be
// reached it keeps the last answer — or, with none (the app restarted), trusts sessionRole, the
// role the person signed in with — so people keep working while the Hub is down (contract rule 5).
// stale reports that the answer is one of those.
//
// An error means the Hub answered but refused the call (e.g. the app key is wrong); deny then.
func (g *Gate) Session(ctx context.Context, personID, organizationID, sessionRole string) (access Access, stale bool, err error) {
	key := sessionKey{personID, organizationID}
	now := g.now()

	g.mu.Lock()
	entry := g.sessions[key]
	if entry != nil && now.Sub(entry.checkedAt) < g.every {
		a := entry.access
		g.mu.Unlock()
		return a, false, nil
	}
	g.mu.Unlock()

	fresh, err := g.c.CheckAccess(ctx, personID, organizationID)
	if err != nil {
		if !Unreachable(err) {
			return Access{}, false, err
		}
		if entry != nil {
			return entry.access, true, nil
		}
		return Access{Active: true, Role: sessionRole}, true, nil
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	// Something newer landed while the Hub was asked — RememberAccess after the app changed this
	// person's access, or a sign-in. It wins: this answer may predate that change.
	if cur := g.sessions[key]; cur != nil && cur != entry {
		return cur.access, false, nil
	}
	g.sessions[key] = &sessionEntry{access: *fresh, checkedAt: now}
	g.pruneLocked(now)
	return *fresh, false, nil
}

// Token says who a personal API token acts as, with their role in this app. ErrNotFound when the
// Hub says the token doesn't work here. Answers (including "not found") are kept 60 s. Unlike a
// session, a token isn't trusted while the Hub can't be reached: like a new sign-in, it waits.
func (g *Gate) Token(ctx context.Context, token string) (*TokenIdentity, error) {
	key := sha256.Sum256([]byte(token))
	now := g.now()

	g.mu.Lock()
	if e := g.tokens[key]; e != nil && now.Sub(e.checkedAt) < g.tokenTTL {
		id := e.identity
		g.mu.Unlock()
		if id == nil {
			return nil, ErrNotFound
		}
		cp := *id
		return &cp, nil
	}
	g.mu.Unlock()

	id, err := g.c.VerifyToken(ctx, token)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return nil, err
	}

	g.mu.Lock()
	g.tokens[key] = &tokenEntry{identity: id, checkedAt: now}
	g.pruneLocked(now)
	g.mu.Unlock()

	if id == nil {
		return nil, ErrNotFound
	}
	cp := *id
	return &cp, nil
}

// Forget drops what the Gate knows about a person (e.g. on sign-out). Not after changing their
// access: with nothing known, a Hub outage falls back to their session's role — see
// RememberAccess.
func (g *Gate) Forget(personID, organizationID string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.sessions, sessionKey{personID, organizationID})
}

// pruneLocked drops old entries once the maps grow large. Caller holds g.mu.
func (g *Gate) pruneLocked(now time.Time) {
	if len(g.sessions) > pruneAbove {
		for k, e := range g.sessions {
			if now.Sub(e.checkedAt) > forgetAfter {
				delete(g.sessions, k)
			}
		}
	}
	if len(g.tokens) > pruneAbove {
		for k, e := range g.tokens {
			if now.Sub(e.checkedAt) > g.tokenTTL {
				delete(g.tokens, k)
			}
		}
	}
}

// Unreachable reports whether err means the Hub couldn't answer (network failure, timeout, a 5xx,
// or 429 too busy) as opposed to answering "no" — e.g. to tell a person "try again shortly" rather
// than "your sign-in link expired".
func Unreachable(err error) bool {
	var he *Error
	if errors.As(err, &he) {
		return he.Status >= 500 || he.Status == http.StatusTooManyRequests
	}
	// No answer at all (network failure, timeout, unreadable reply) — unless the caller itself
	// gave up, which says nothing about the Hub.
	return !errors.Is(err, context.Canceled)
}
