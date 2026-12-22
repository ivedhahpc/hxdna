package hubapp

import (
	"context"
	"slices"
	"time"
)

// RunOptions tune Run. Every field is optional.
type RunOptions struct {
	// Every is how often to send a heartbeat. Default 60 s — the Hub shows an app as down after
	// 3 minutes without one.
	Every time.Duration
	// Status returns the heartbeat to send (status ok|degraded and a one-line detail). Nil means
	// always ok. Version defaults to the manifest's.
	Status func() Heartbeat
	// Logf receives one line per failure (and when the Hub first accepts the manifest).
	Logf func(format string, args ...any)
	// Rooms, when set, receives the rooms this app was approved into (room.go) at the first tick
	// and whenever they change — a role approved or revoked, or an app joining or leaving the
	// other side. Called from Run's goroutine; nil means the app is in no rooms. An error means
	// the app couldn't apply them (e.g. its database didn't take a revocation): they're handed
	// over again next tick, until it succeeds, so a revoked role can't stay live because of one
	// failed write.
	Rooms func([]Room) error
}

const defaultHeartbeatEvery = 60 * time.Second

// Run tells the Hub what this app is, then keeps telling it the app is up, until ctx ends.
// Start it in its own goroutine at app start:
//
//	go hub.Run(ctx, func() hubapp.Manifest { return hubapp.Manifest{Description: "…", Version: version} },
//		hubapp.RunOptions{Logf: log.Printf})
//
// manifest is read on every tick: the manifest is sent until the Hub accepts it, and again
// whenever it changes (e.g. an admin edits the app's description) — within one tick. Run is the
// only sender, so an older manifest can never overwrite a newer one. A failure never stops the
// heartbeats, and a failed heartbeat is simply sent again next tick.
func (c *Client) Run(ctx context.Context, manifest func() Manifest, opts RunOptions) {
	every := opts.Every
	if every <= 0 {
		every = defaultHeartbeatEvery
	}
	logf := opts.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}

	var accepted *Manifest
	var current []Room
	roomsRead := false
	tick := func() {
		callCtx, cancel := context.WithTimeout(ctx, every/2)
		defer cancel()
		m := manifest()
		if accepted == nil || !sameManifest(*accepted, m) {
			res, err := c.SetManifest(callCtx, m)
			if err != nil {
				logf("hubapp: manifest not accepted yet: %v", err)
			} else {
				accepted = &m
				logf("hubapp: manifest accepted (hub contract %s, permissions %v)", res.ContractVersion, res.Permissions)
			}
		}
		hb := Heartbeat{Status: StatusOK}
		if opts.Status != nil {
			hb = opts.Status()
		}
		if hb.Version == "" {
			hb.Version = m.Version
		}
		if err := c.Heartbeat(callCtx, hb); err != nil {
			logf("hubapp: heartbeat failed: %v", err)
		}
		if opts.Rooms != nil {
			rooms, err := c.Rooms(callCtx)
			if err != nil {
				logf("hubapp: rooms not read: %v", err)
			} else if !roomsRead || !sameRooms(rooms, current) {
				if err := opts.Rooms(rooms); err != nil {
					logf("hubapp: rooms not applied, trying again next tick: %v", err)
				} else {
					current, roomsRead = rooms, true
				}
			}
		}
	}

	tick()
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			tick()
		}
	}
}

func sameManifest(a, b Manifest) bool {
	return a.Description == b.Description && a.Version == b.Version && slices.Equal(a.Permissions, b.Permissions) &&
		slices.Equal(a.Provides, b.Provides) && slices.Equal(a.Uses, b.Uses)
}
