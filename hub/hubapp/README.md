# hxdna/hub/hubapp

An app's side of the **Hub contract** (v1): sign people in through the Hub, keep checking they
still have access, verify their API tokens, look up people and organizations, decide access
requests, prove an install to another app, and report the app's manifest and heartbeat.

```
go get github.com/ivedhahpc/hxdna@latest   # import github.com/ivedhahpc/hxdna/hub/hubapp
```

Part of the hxdna module; the package itself uses the standard library only. The contract itself:
`docs/architecture/hub-contract.md` in the hive docs repo.

## The shape of it

```
app ──▶ Hub   every call, /hub/v1, Authorization: Bearer <app key>
Hub ──▶ app   never — only the person's browser, at launch (?code=…)
```

| You need | Call |
|---|---|
| Sign someone in (your launch URL got `?code=`) | `RedeemSignIn` → `Gate.Remember` |
| On each request: may they still use the app, with which role? | `Gate.Session` (asks the Hub at most every 5 min) |
| A client sent a personal API token | `Gate.Token` (cached 60 s) |
| Names for "assigned to", pickers | `People`, `Person` |
| Organizations that installed you | `Organizations` (`IsHubOperator` = runs this Hub) |
| Approve / decline / change / remove | `AccessRequests`, `ApproveAccessRequest`, `DeclineAccessRequest`, `SetPersonRole`, `RemovePerson` — then `Gate.RememberAccess` with the result |
| Get work from Ops Console for every organization that installed you | `go hub.KeepConnected(ctx, connectFunc, opts)` — each round (5 min) a `ProveInstall` per organization, handed to Console; Console checks it with `VerifyInstall` (5 min, one use) |
| Tell the Hub you exist and are up | `go hub.Run(ctx, manifestFunc, opts)` at start |

## Use

```go
hub, err := hubapp.New(cfg.HubURL, cfg.HubAppKey, hubapp.WithCA(caPEM)) // WithCA only for a private CA
gate := hub.NewGate()
go hub.Run(ctx, func() hubapp.Manifest { return hubapp.Manifest{Description: desc(), Version: version} },
	hubapp.RunOptions{Logf: log.Printf})

// GET /sso-callback?code=…
signIn, err := hub.RedeemSignIn(r.Context(), code) // ErrUnauthorized: used/expired code
gate.Remember(signIn)
// …mint your own session (your own secret, ≤ 8 h) from signIn.Person / .Organization / .Role

// middleware, on every request with a session
access, _, err := gate.Session(r.Context(), personID, orgID, sessionRole)
if err != nil || !access.Active {
	// end the session: the person was removed, or the Hub refused the app key
}
// use access.Role, not the session's role — a role change applies at the next check

// a request carrying an API token
id, err := gate.Token(r.Context(), token) // ErrNotFound: not valid for this app
```

## Rules it keeps for you

- **5-minute re-check, on use** — no background polling. A person removed in the Hub is cut off
  within 5 minutes of their next request.
- **Hub down → keep working.** `Gate.Session` keeps the last answer (or, after a restart, the role
  the person signed in with) and reports `stale`. A person already removed stays removed.
- **A change you just made isn't undone.** An access check that was already in flight when you
  called `RememberAccess` (or a sign-in landed) doesn't overwrite it.
- **Tell "down" from "no".** `Unreachable(err)` is true when the Hub couldn't answer — say "try
  again shortly", not "your link expired".
- **Tokens wait for the Hub.** A token isn't trusted while the Hub can't be reached — like a new
  sign-in.
- **Manifest until accepted, and again when it changes; a heartbeat every minute.** `Run` reads
  your manifest func each tick and is the only sender, so an edit reaches the Hub within a minute
  and an older manifest never overwrites a newer one. Three missed heartbeats = **down** on the
  Hub's Health page.
- **Your own changes apply at once.** After `SetPersonRole` / `RemovePerson`, `Gate.RememberAccess`
  records the result, so it holds even if the Hub goes down right after.
