package hubapp

import (
	"context"
	"net/http"
	"slices"
)

// Links between apps: the app network. An app says in its manifest which interfaces it provides
// and which it uses (Manifest.Provides, Manifest.Uses). When one app uses an interface another
// provides, the Hub opens a link request between them; a Hub admin approves it once the Hub's
// checks pass (both apps up, both name the interface at the same version). Then each side reads
// the link here and the two talk over the Hub's NATS server (Link.Bus): every app connects out to
// it, so an app behind a firewall, or one with no web server at all, can still be linked. The Hub
// lets each app use only its own links' subjects there. Revoking a link takes it out of Links and
// out of both apps' NATS permissions. The hxdna/hub/linkbus package carries HTTP calls over a link.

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

// Peer is the app at the other end of a link.
type Peer struct {
	Slug string `json:"slug"`
	Name string `json:"name"`
}

// Bus is where linked apps talk: the Hub's NATS server. Connect with User and the app's own Hub
// key as the password.
type Bus struct {
	// URL is the NATS server, e.g. tls://10.0.0.5:4224.
	URL string `json:"url"`
	// CAPEM is the CA the NATS server's certificate is signed with; empty for a public certificate.
	CAPEM string `json:"ca_pem,omitempty"`
	// User is the name this app signs in to NATS with (its slug).
	User string `json:"user"`
}

// Link is an approved link between this app and another.
type Link struct {
	ID        string    `json:"id"`
	Interface Interface `json:"interface"`
	// Role is this app's side: provider or consumer.
	Role string `json:"role"`
	Peer Peer   `json:"peer"`
	// Bus is the same for every link of one Hub.
	Bus Bus `json:"bus"`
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
