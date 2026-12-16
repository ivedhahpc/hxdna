package hubapp

import (
	"context"
	"time"
)

// ConnectFunc hands another app (Ops Console) a proof that org installed this app — e.g. PUT
// {CONSOLE_URL}/console/connections {proof}. The other app checks it with VerifyInstall.
type ConnectFunc func(ctx context.Context, org Organization, proof string) error

// ConnectOptions tune KeepConnected.
type ConnectOptions struct {
	// Every is how often to go round every organization. Default 5 minutes: an organization that
	// installs the app is connected within that.
	Every time.Duration
	// Logf receives one line when an organization's outcome changes (connected, or a new error),
	// not on every round.
	Logf func(format string, args ...any)
}

const defaultConnectEvery = 5 * time.Minute

// KeepConnected keeps another app told which organizations installed this one: at once, then
// every opts.Every, for each organization in Organizations, it gets a proof (ProveInstall) and
// passes it to connect. Blocks until ctx is done; run it in its own goroutine. A failure for one
// organization doesn't stop the others, and is tried again next round.
func (c *Client) KeepConnected(ctx context.Context, connect ConnectFunc, opts ConnectOptions) {
	every := opts.Every
	if every <= 0 {
		every = defaultConnectEvery
	}
	logf := opts.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}

	// last outcome per organization ("" = connected), so a steady state logs once.
	last := map[string]string{}
	report := func(org Organization, err error) {
		outcome := ""
		if err != nil {
			outcome = err.Error()
		}
		if prev, seen := last[org.ID]; seen && prev == outcome {
			return
		}
		last[org.ID] = outcome
		if err != nil {
			logf("hubapp: not connected for organization %s (%s): %v", org.Name, org.ID, err)
		} else {
			logf("hubapp: connected for organization %s (%s)", org.Name, org.ID)
		}
	}

	round := func() {
		callCtx, cancel := context.WithTimeout(ctx, every/2)
		defer cancel()
		orgs, err := c.Organizations(callCtx)
		if err != nil {
			logf("hubapp: list organizations to connect: %v", err)
			return
		}
		current := make(map[string]bool, len(orgs))
		for _, org := range orgs {
			current[org.ID] = true
			p, err := c.ProveInstall(callCtx, org.ID)
			if err == nil {
				err = connect(callCtx, org, p.Proof)
			}
			report(org, err)
		}
		for id := range last {
			if !current[id] {
				delete(last, id)
			}
		}
	}

	round()
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			round()
		}
	}
}
