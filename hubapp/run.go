package hubapp

import (
	"context"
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
}

const defaultHeartbeatEvery = 60 * time.Second

// Run tells the Hub what this app is, then keeps telling it the app is up, until ctx ends.
// Start it in its own goroutine at app start:
//
//	go hub.Run(ctx, hubapp.Manifest{Description: "…", Version: version}, hubapp.RunOptions{Logf: log.Printf})
//
// The manifest is retried on every tick until the Hub accepts it; a failure never stops the
// heartbeats, and a failed heartbeat is simply sent again next tick.
func (c *Client) Run(ctx context.Context, m Manifest, opts RunOptions) {
	every := opts.Every
	if every <= 0 {
		every = defaultHeartbeatEvery
	}
	logf := opts.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}

	manifestSent := false
	tick := func() {
		callCtx, cancel := context.WithTimeout(ctx, every/2)
		defer cancel()
		if !manifestSent {
			res, err := c.SetManifest(callCtx, m)
			if err != nil {
				logf("hubapp: manifest not accepted yet: %v", err)
			} else {
				manifestSent = true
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
