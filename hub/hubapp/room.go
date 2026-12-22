package hubapp

import (
	"context"
	"net/http"
	"slices"
)

// Rooms: how apps talk to each other. A room is one interface at one version, e.g. app-requests
// v1. An app's manifest says which interfaces it provides and which it uses (Manifest.Provides,
// Manifest.Uses): each one asks for a role in that interface's room. Nobody creates rooms: a room
// exists because an interface does. A Hub admin approves each app's role once, and from then on
// the app may talk to every app on the other side of the room: a user may call any provider, and
// a provider may call back any user. They talk over the Hub's NATS server (Room.Bus): every app
// connects out to it, so an app behind a firewall, or one with no web server at all, can still
// take part. The Hub lets each app use only its own rooms, on its own side. Revoking a role takes
// the room out of Rooms and out of the app's NATS permissions. The hxdna/hub/appbus package
// carries HTTP calls in a room.

// Interface is something one app provides and another uses, e.g. {Name: "app-requests",
// Version: 1}: the name of a room. Name: lowercase letters, digits and "-". Version is the major
// version: a v2 is another room.
type Interface struct {
	Name    string `json:"name"`
	Version int    `json:"version"`
}

// Room roles: which side of the interface this app is on.
const (
	RoleProvider = "provider"
	RoleConsumer = "consumer"
)

// Member is an app in a room.
type Member struct {
	Slug string `json:"slug"`
	Name string `json:"name"`
}

// Bus is where apps in a room talk: the Hub's NATS server. Connect with User and the app's own
// Hub key as the password.
type Bus struct {
	// URL is the NATS server, e.g. tls://10.0.0.5:4224.
	URL string `json:"url"`
	// CAPEM is the CA the NATS server's certificate is signed with; empty for a public certificate.
	CAPEM string `json:"ca_pem,omitempty"`
	// User is the name this app signs in to NATS with (its slug).
	User string `json:"user"`
}

// Room is a room this app was approved into.
type Room struct {
	Interface Interface `json:"interface"`
	// Role is this app's side: provider or consumer.
	Role string `json:"role"`
	// Members are the apps on the other side, approved and active: the ones this app may call,
	// and that may call it. Empty while nobody is there yet.
	Members []Member `json:"members"`
	// Bus is the same for every room of one Hub.
	Bus Bus `json:"bus"`
}

// RoomHealth is how a room works from this app's side, sent with the heartbeat
// (Heartbeat.Rooms): ok, or degraded with why. The Hub shows it on the app's place in the room.
type RoomHealth struct {
	Interface Interface `json:"interface"`
	Status    string    `json:"status"`
	Detail    string    `json:"detail,omitempty"`
}

// Rooms lists the rooms this app was approved into. Run calls it every tick and hands changes to
// RunOptions.Rooms; call it directly only if you don't use Run.
func (c *Client) Rooms(ctx context.Context) ([]Room, error) {
	var out []Room
	if err := c.do(ctx, http.MethodGet, "/rooms", nil, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func sameRooms(a, b []Room) bool {
	return slices.EqualFunc(a, b, func(x, y Room) bool {
		return x.Interface == y.Interface && x.Role == y.Role && x.Bus == y.Bus && slices.Equal(x.Members, y.Members)
	})
}
