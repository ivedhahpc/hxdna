package hubapp

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"net/http"
	"slices"
)

// Links between apps: the app network. An app says in its manifest which interfaces it provides
// and which it uses (Manifest.Provides, Manifest.Uses). When one app uses an interface another
// provides, the Hub opens a link request between them; a Hub admin approves it once the Hub's
// checks pass (both apps up, both name the interface at the same version, both say where their
// API is). Then each side reads the link here — the other app's address and CA, and a secret for
// this link alone — and the two talk directly. The Hub is never in the traffic. Revoking a link
// takes it out of Links at once.

// Interface is something one app provides and another uses, e.g. {Name: "app-requests",
// Version: 1}. Name: lowercase letters, digits and "-". Version is the major version: a link
// needs both sides on the same one.
type Interface struct {
	Name    string `json:"name"`
	Version int    `json:"version"`
}

// Link roles: which side of the interface this app is on.
const (
	RoleProvider = "provider"
	RoleConsumer = "consumer"
)

// Peer is the app at the other end of a link, as it described itself in its manifest.
type Peer struct {
	Slug   string `json:"slug"`
	Name   string `json:"name"`
	APIURL string `json:"api_url"`
	// CAPEM is the CA the peer's HTTPS certificate is signed with; empty for a public certificate.
	CAPEM string `json:"ca_pem,omitempty"`
}

// Link is an approved link between this app and another.
type Link struct {
	ID        string    `json:"id"`
	Interface Interface `json:"interface"`
	// Role is this app's side: provider or consumer.
	Role string `json:"role"`
	Peer Peer   `json:"peer"`
	// Secret is shared by the two apps of this link and nobody else. Use Key to make the keys the
	// interface needs from it, rather than using it directly.
	Secret string `json:"secret"`
}

// Key derives a key for one purpose from the link's secret (HMAC-SHA256(secret, purpose)), so one
// secret gives each use its own key — e.g. Key("app-secret") for calls one way and
// Key("signing") to sign calls the other way. Both sides derive the same key.
func (l Link) Key(purpose string) []byte {
	m := hmac.New(sha256.New, []byte(l.Secret))
	m.Write([]byte(purpose))
	return m.Sum(nil)
}

// LinkHealth is how a link works from this app's side, sent with the heartbeat
// (Heartbeat.Links): ok, or degraded with why. The Hub shows it on the link.
type LinkHealth struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// Links lists this app's approved links. Run calls it every tick and hands changes to
// RunOptions.Links; call it directly only if you don't use Run.
func (c *Client) Links(ctx context.Context) ([]Link, error) {
	var out []Link
	if err := c.do(ctx, http.MethodGet, "/links", nil, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func sameLinks(a, b []Link) bool {
	return slices.EqualFunc(a, b, func(x, y Link) bool { return x == y })
}
