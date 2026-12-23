// Package ops is the ops/v1 interface: the contract between Console and its workers. A worker
// declares what it offers Console's pipelines (triage, resolver, lookup, diagnose, alerts, and
// the commands Console calls unattended for enrichment and metrics) in one Contract, stored in
// its manifest under Extensions["ops/v1"] with Set; Console reads it back with From. The
// payloads those pipelines exchange (TriageResponse, DiagnosisResult, AlertCard, Metric…) are
// here too.
//
// It is its own module, versioned on its own, so the hxdna core never learns Console's words
// and a change here concerns only Console and the workers that speak ops/v1.
package ops

import (
	"encoding/json"
	"errors"
	"fmt"
	"github.com/ivedhahpc/hxdna/worker"
	"regexp"
)

// Extension is the key Contract is stored under in worker.Manifest.Extensions.
const Extension = "ops/v1"

// Contract is everything a worker offers Console, in one place.
type Contract struct {
	// Triage lists the worker's evidence-collection commands, each with the outcomes it can
	// return.
	Triage []TriageEntry `json:"triage,omitempty"`
	// Resolver lists the actions the resolver can dispatch.
	Resolver []worker.ContractEntry `json:"resolver,omitempty"`
	// Lookup declares the actions this worker exposes as eligible steps in a saved Lookup chain
	// — same self-contained shape as Resolver (own InputSchema/OutputSchema; ActionKey must
	// match a real registered handler key, since dispatch is routed by that string). A separate
	// opt-in from Commands' Kind == "ask": "ask" marks a command safe for the operator's own
	// Ask box in the moment, while Lookup marks it additionally safe to be wired into a saved,
	// unattended chain a human configures once and never revisits.
	Lookup []LookupEntry `json:"lookup,omitempty"`
	// Diagnose declares the diagnoses this worker runs when an operator asks why a ticket is
	// waiting for a person. See DiagnoseEntry.
	Diagnose []DiagnoseEntry `json:"diagnose,omitempty"`
	// Alerts is this worker's recheck policy for the alert->incident pipeline — nil for a worker
	// that publishes no alerts. RecheckIntervalSeconds/MaxRetries are the default and the floor:
	// Console may wait longer or retry more for some alerts (its alert rules, e.g. for alerts
	// known to flap), never less — the worker knows how often its source updates and what keeps
	// it under its rate limits. An incident cannot be raised without a valid policy. Types
	// optionally lists the kinds of alert the worker raises, each with its own timing.
	Alerts *AlertPolicy `json:"alerts,omitempty"`
	// EnrichCommandKey names the one command (must exist in the manifest's Commands, and should
	// be Kind == "ask") Console calls for automated pre-triage enrichment, with no human present
	// to pick, so it needs one unambiguous answer, not a menu. Empty for a worker with nothing
	// worth auto-enriching with, or exactly one ask command, where there's nothing to pick.
	EnrichCommandKey string `json:"enrich_command_key,omitempty"`
	// MetricsCommandKey names the one command (must exist in Commands) Console calls right
	// after a triage completes to push its metrics on. A real side-effecting write (it pushes to
	// an observability backend), so unlike EnrichCommandKey it should NOT be Kind == "ask".
	// Empty for a worker with no metrics push.
	MetricsCommandKey string `json:"metrics_command_key,omitempty"`
	// Identify is how this worker answers Console's first-touch question, "what do you know as
	// gpu-17?": the records it holds for a name, and the keys Console matches them on. nil for
	// a worker that holds no records of its own. See IdentifyEntry.
	Identify *IdentifyEntry `json:"identify,omitempty"`
}

// IdentifyEntry declares the worker's identify command and the keys its records carry.
//
// Console sends CommandKey as an HxCommand whose ResourceID is the name it was given (a
// hostname from a ticket, an IP from an alert…). The worker answers with an IdentifyResult:
// every record in System that the name could mean, each with its keys. Console never asks the
// worker how strong a key is per answer: Keys says it once, here.
type IdentifyEntry struct {
	// CommandKey is the command Console sends; it must be one of the manifest's Commands.
	CommandKey string `json:"command_key"`
	// System names the system the records come from, e.g. "netbox", "bmc", "prometheus". A
	// record is known to Console as System + IdentifyRecord.LocalID.
	System string `json:"system"`
	// Keys lists every key scheme the worker reports, and whether each is strong.
	Keys []KeyScheme `json:"keys"`
}

// KeyScheme is one kind of key a worker's records carry.
type KeyScheme struct {
	// Scheme names the key: "serial", "mac", "hostname", "ip", "order_number"… Two records
	// match only on the same scheme and value.
	Scheme string `json:"scheme"`
	// Strong: a match on this key alone is proof two records are the same thing, so Console
	// links them by itself (a serial number, a MAC). Weak keys (a hostname, an IP) get reused,
	// so a match on one only suggests a link until a person confirms it. The worker decides:
	// it knows its own system, and Console never needs to know what a server or an order is.
	Strong bool `json:"strong"`
	// Description says what the key is, for the person confirming a link.
	Description string `json:"description,omitempty"`
}

// IdentifyResult is the Data of an identify command's HxResult.
type IdentifyResult struct {
	// Records: every record the name could mean. Empty when the worker knows nothing by it.
	Records []IdentifyRecord `json:"records"`
}

// IdentifyRecord is one record in the worker's system: only how to find it, and its keys.
// No business fields: those stay in the system that owns them.
type IdentifyRecord struct {
	// LocalID is the record's own ID in its system (NetBox device 812 → "812").
	LocalID string `json:"local_id"`
	// Kind is the record's kind as a plain label ("server", "vm", "order"), never interpreted.
	Kind string `json:"kind,omitempty"`
	// URL opens the record in its own system, for a person. Optional.
	URL string `json:"url,omitempty"`
	// Keys are the record's matching keys. Every Scheme must be one IdentifyEntry.Keys declares.
	Keys []Key `json:"keys"`
}

// Key is one matching key of a record.
type Key struct {
	Scheme string `json:"scheme"`
	Value  string `json:"value"`
}

// Validate checks the entry is usable: a command, a system, and named, unique key schemes.
func (e IdentifyEntry) Validate() error {
	if e.CommandKey == "" {
		return errors.New("identify: command_key is required")
	}
	if e.System == "" {
		return errors.New("identify: system is required")
	}
	if len(e.Keys) == 0 {
		return errors.New("identify: at least one key scheme is required")
	}
	seen := map[string]bool{}
	for _, k := range e.Keys {
		if k.Scheme == "" {
			return errors.New("identify: a key scheme has no name")
		}
		if seen[k.Scheme] {
			return fmt.Errorf("identify: key scheme %q is declared twice", k.Scheme)
		}
		seen[k.Scheme] = true
	}
	return nil
}

// Strong reports whether scheme is declared, and whether it is strong.
func (e IdentifyEntry) Strong(scheme string) (strong, declared bool) {
	for _, k := range e.Keys {
		if k.Scheme == scheme {
			return k.Strong, true
		}
	}
	return false, false
}

// CheckResult checks a worker's answer against the entry: every record has a LocalID and keys,
// and every key's scheme is declared and has a value.
func (e IdentifyEntry) CheckResult(r IdentifyResult) error {
	for i, rec := range r.Records {
		if rec.LocalID == "" {
			return fmt.Errorf("identify: record %d has no local_id", i)
		}
		if len(rec.Keys) == 0 {
			return fmt.Errorf("identify: record %s has no keys", rec.LocalID)
		}
		for _, k := range rec.Keys {
			if _, ok := e.Strong(k.Scheme); !ok {
				return fmt.Errorf("identify: record %s has key scheme %q, which the manifest doesn't declare", rec.LocalID, k.Scheme)
			}
			if k.Value == "" {
				return fmt.Errorf("identify: record %s has an empty %s", rec.LocalID, k.Scheme)
			}
		}
	}
	return nil
}

// TriageEntry is one triage command: an action, plus the outcomes it can return.
type TriageEntry struct {
	worker.ContractEntry
	// PossibleOutcomes is the full set of outcomes this command can return. Each worker type
	// declares its own vocabulary here, with a description per outcome; Console uses the Value
	// to offer a real choice of named outcomes instead of free text that has to coincidentally
	// match whatever string the worker eventually returns.
	PossibleOutcomes []TriageOutcomeDescriptor `json:"possible_outcomes,omitempty"`
}

// LookupEntry is one action offered to saved Lookup chains.
type LookupEntry struct {
	worker.ContractEntry
	// SensitiveFields names the OutputSchema keys that carry customer- or environment-
	// identifying data the worker author does not want forwarded to a third-party AI call —
	// e.g. a NetBox lookup's "customer_name". The worker is the sole authority on which of its
	// own fields this means; nothing here is inferred or validated by hxdna or Console. Left
	// empty, every field is treated as safe to forward. Console re-resolves this from the
	// worker's manifest at the point it redacts — it must never trust a copy handed back by a
	// client, or redaction could be defeated by anything that echoes a stale result back.
	SensitiveFields []string `json:"sensitive_fields,omitempty"`
}

// Set stores c in m.Extensions. Fails on an invalid alert policy: a bad contract is the
// worker's own bug, so it refuses to start rather than announce it.
func Set(m *worker.Manifest, c Contract) error {
	if c.Alerts != nil {
		if err := c.Alerts.Validate(); err != nil {
			return fmt.Errorf("ops: %w", err)
		}
	}
	if c.Identify != nil {
		if err := c.Identify.Validate(); err != nil {
			return fmt.Errorf("ops: %w", err)
		}
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if m.Extensions == nil {
		m.Extensions = map[string]json.RawMessage{}
	}
	m.Extensions[Extension] = raw
	return nil
}

// From reads a worker's Contract from its manifest; the zero Contract when it declares none.
func From(m worker.Manifest) (Contract, error) {
	var c Contract
	raw, ok := m.Extensions[Extension]
	if !ok {
		return c, nil
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return Contract{}, fmt.Errorf("ops: bad %s in manifest: %w", Extension, err)
	}
	return c, nil
}

// TriageOutcome is the structured triage classification computed deterministically
// by the worker from its collected evidence. Workers include this in the triage
// command result so the control plane never asks an LLM to make rule-based decisions.
// Value is the classification string (e.g. "restart_service") — the same vocabulary
// declared by ContractEntry.PossibleOutcomes and matched against a named outcome
// downstream, so it is deliberately named "outcome" end to end rather than
// "decision"/"action" at some hops and "outcome" at others.
type TriageOutcome struct {
	Value    string `json:"value"`
	Severity string `json:"severity"`
	Trigger  string `json:"trigger"`
	Findings string `json:"findings"`
}

// TriageResponse is the Data payload returned by a triage command.
// Evidence is preserved as raw JSON so each side can decode it into its own typed struct.
type TriageResponse struct {
	Evidence json.RawMessage `json:"evidence"`
	Outcome  TriageOutcome   `json:"outcome"`
	// Metrics is optional — the observability numbers this triage worker considers worth
	// graphing, in a shape it defines itself (name, kind, value, labels). The control plane
	// never reads or interprets this; it only relays it, opaque, to whichever worker a
	// ServiceBroker has configured as its Metrics Worker (see
	// docs/architecture/observability-metrics.md in the docs repo). Only the worker that
	// produced Evidence in the first place is ever expected to know what's worth reporting
	// out of it — that's a domain judgment the control plane and every other worker must
	// stay out of, same reasoning as why Evidence itself is opaque JSON.
	Metrics []Metric `json:"metrics,omitempty"`
}

// DiagnoseEntry is one diagnosis a worker offers in its Contract.Diagnose. Diagnose is the
// pipeline that answers why a ticket waiting for a person is in that state, once someone asks:
// an operator reviewing it clicks Diagnose, and the control plane runs the entry whose Triggers
// holds the ticket's triage trigger (TriageOutcome.Trigger), from the Contract.Diagnose of the
// worker that triaged it, against the ticket's device as HxCommand.ResourceID. Never during
// automated triage — it runs only when someone is there to read it.
//
// A diagnosis walks a fixed chain of yes/no questions the worker answers from evidence by its
// own rules, and stops at a cause or at the first question it can't answer. Read-only, always: it
// runs on demand with no approval, so it never changes anything on the device — fixing is what
// playbooks are for. It returns DiagnosisResult.
//
// A trigger belongs to at most one entry in a worker's Contract.Diagnose, and every trigger named
// must be one the worker's triage declares (TriageOutcomeDescriptor.Triggers). An entry with no
// Triggers is reached only through another entry's DiagnosisResult.Next. Its own type, not more
// fields on ContractEntry, so diagnose-only fields can't ride along into another pipeline's list.
type DiagnoseEntry struct {
	worker.ContractEntry
	// Triggers are the triage triggers this entry diagnoses.
	Triggers []string `json:"triggers,omitempty"`
	// PossibleCauses is every cause this entry can return, each with who fixes it.
	PossibleCauses []CauseDescriptor `json:"possible_causes"`
}

// DiagnosisAnswer is one step's answer. Unknown — the evidence couldn't settle it — ends the
// chain there; nothing past an unknown is guessed.
type DiagnosisAnswer string

const (
	DiagnosisYes     DiagnosisAnswer = "yes"
	DiagnosisNo      DiagnosisAnswer = "no"
	DiagnosisUnknown DiagnosisAnswer = "unknown"
)

// FixOwner is who acts on a cause. A small fixed set the control plane understands, so it can
// route a cause without reading worker-specific words; one it doesn't know is treated as
// FixOwnerPerson.
type FixOwner string

const (
	// FixOwnerRemote: fixable from software without taking the device out of service.
	FixOwnerRemote FixOwner = "remote"
	// FixOwnerMaintenance: fixable from software once the device is drained (e.g. a GPU reset).
	FixOwnerMaintenance FixOwner = "maintenance"
	// FixOwnerDC: needs hands on the hardware at the data center (reseat, cable, optic).
	FixOwnerDC FixOwner = "dc"
	// FixOwnerVendor: needs the hardware vendor (an RMA).
	FixOwnerVendor FixOwner = "vendor"
	// FixOwnerPlatform: needs the platform the device serves (e.g. its marketplace renewing the
	// host's credentials).
	FixOwnerPlatform FixOwner = "platform"
	// FixOwnerPerson: needs a person to look — the cause has no owner above. A diagnosis that
	// ended in unknown (no cause) goes to a person too.
	FixOwnerPerson FixOwner = "person"
)

// CauseDescriptor documents one cause a diagnose entry can return, with who fixes it — declared
// up front in the manifest, as PossibleOutcomes is for triage, so the control plane knows every
// answer before one arrives. FixOwner lives here only: the control plane looks a result's Cause
// up here, so a cause can't name one owner in the manifest and another in a result.
type CauseDescriptor struct {
	Value       string   `json:"value"`
	FixOwner    FixOwner `json:"fix_owner"`
	Description string   `json:"description"`
}

// DiagnosisStep is one question in the chain, its answer, and why — the same Reason/Evidence
// pair as PlaybookCheckResult.
type DiagnosisStep struct {
	Question string          `json:"question"`
	Answer   DiagnosisAnswer `json:"answer"`
	// Reason is one line in the worker's words (e.g. "restarts=77818, 400 exits in 15m").
	Reason string `json:"reason"`
	// Evidence is optional detail behind the answer (e.g. the log lines), opaque to the control
	// plane — shown to an operator who expands the step, never read.
	Evidence json.RawMessage `json:"evidence,omitempty"`
}

// DiagnosisDetail is one named value acting on the cause needs — kept as a list so the worker
// decides the order people read them in.
type DiagnosisDetail struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// DiagnosisResult is the Data payload every DiagnoseEntry returns.
type DiagnosisResult struct {
	// Cause is one of the entry's PossibleCauses, decided by the worker's own rules — or empty
	// exactly when the chain stopped at an unknown, with no cause to name.
	Cause string `json:"cause"`
	// Chain is every question asked, in order — at least one. Its last step is unknown exactly
	// when Cause is empty.
	Chain []DiagnosisStep `json:"chain"`
	// Detail is what acting on the cause needs (an exit error, a bus ID, a switch port), in the
	// order to read it. Shown, never interpreted.
	Detail []DiagnosisDetail `json:"detail,omitempty"`
	// Next names deeper entries in the same worker's Contract.Diagnose (by ActionKey) that could
	// go further where this chain stopped. Offered to the operator, never run by themselves; one
	// that runs gets the same ResourceID and this result's Detail as HxCommand.Params.
	Next []string `json:"next,omitempty"`
}

// MetricKind is the Prometheus metric type this value should be exposed as. Deliberately just
// counter/gauge — both single-value types Metric's one float64 Value can actually represent.
// A real Prometheus histogram needs bucket boundaries plus separate _sum/_count series, none of
// which fit this envelope; adding MetricKindHistogram here would be a constant with no valid
// implementation, not a real option. If a worker ever needs histogram-shaped data, that's a
// different, richer envelope to design when that real case shows up — not a value to pre-add now.
type MetricKind string

const (
	MetricKindCounter MetricKind = "counter"
	MetricKindGauge   MetricKind = "gauge"
)

// Metric is a single observability data point a worker wants graphed, in a transport
// envelope shared by every worker regardless of domain — deliberately NOT a schema of named
// domain fields (that was tried and rejected: it assumes every worker's numbers look alike,
// which they don't — a GPU count and a queue depth have nothing in common except that
// they're both "a number worth graphing"). Name/Kind/Labels are entirely the emitting
// worker's own choice; nothing here is centrally registered or validated by hxdna or the
// control plane.
type Metric struct {
	Name   string            `json:"name"`
	Kind   MetricKind        `json:"kind"`
	Value  float64           `json:"value"`
	Labels map[string]string `json:"labels,omitempty"`
}

// TriageOutcomeDescriptor documents one value a triage entry's command can return as its
// classification, paired with a human-readable explanation — the same Value+Description shape
// Command and ContractEntry already use, so an outcome is described the same way a command is
// rather than being a bare, unexplained string.
type TriageOutcomeDescriptor struct {
	Value       string `json:"value"`
	Description string `json:"description"`

	// EvidenceFields declares the dot-paths into this triage entry's evidence JSON that are
	// meaningful when this specific outcome fires, as path → human-readable description (same
	// shape as InputSchema, deliberately reusing that type rather than inventing a new one).
	// Evidence shape is otherwise opaque JSON the control plane cannot introspect — this is the
	// worker's own declaration of which fields are worth surfacing for this outcome (e.g. a
	// resolver step's schedule_job scheduled_at_from), scoped to the outcome rather than dumped
	// as one flat schema for the whole evidence blob, most of which is irrelevant to any given
	// outcome. Optional — omit for outcomes with no fields worth surfacing this way. Nothing
	// enforces these paths actually resolve against real evidence; keeping them accurate is the
	// worker author's responsibility, same as every other manifest declaration.
	EvidenceFields worker.InputSchema `json:"evidence_fields,omitempty"`

	// Triggers is every TriageOutcome.Trigger this outcome can come with — the specific fault
	// behind it (e.g. outcome maintenance_required, triggers gpus_missing, runpod_service_down).
	// Declared so a DiagnoseEntry can be checked against real triggers, and a renamed trigger
	// can't silently leave its diagnosis unreachable. Optional for a worker with no diagnoses.
	Triggers []string `json:"triggers,omitempty"`
}

// AlertCard is the payload a worker publishes on hx.agents.{org}.{worker}.alert to
// self-initiate the alert->incident pipeline. Org/worker identity is deliberately not a
// field here — the control plane takes it from the NATS subject instead, so a worker
// can't spoof another org/worker by what it puts in the JSON body.
type AlertCard struct {
	// Type names the kind of alert, one of the worker's Contract.Alerts.Types (e.g.
	// "unlisted_node"), so the control plane matches it exactly instead of reading Message.
	// Omitted by a worker that declares no types; the control plane then uses the worker's
	// default timing. A type the manifest doesn't (yet) declare is still raised, on the default.
	Type string `json:"type,omitempty"`

	ResourceID string `json:"resource_id"`
	Source     string `json:"source"`   // e.g. "monitoring-system"
	Severity   string `json:"severity"` // low | medium | high | critical
	Message    string `json:"message"`
	AlertID    string `json:"alert_id"` // source's own stable ID — the worker republishes every still-failing alert on every poll tagged with this, so the control plane is responsible for rejecting repeats.

	// ResourceURL is a human-browsable link to this resource in the source system (e.g.
	// a NetBox device's own page) — not an API endpoint. Entirely optional: a worker
	// only sets it if it can construct one itself, same posture as every other field
	// here. Omitted means no link, never a guessed or fabricated one; the control plane
	// never derives this from ResourceID/Source on its own.
	ResourceURL string `json:"resource_url,omitempty"`

	// ResourceType is the source's own entity/asset-class label for what ResourceID
	// refers to (e.g. a monitoring source's "device"/"port"/"sensor"). Informational only,
	// like FirstFailed/FailCount below — nothing in the control plane branches on it today.
	// Omitted if the source doesn't distinguish resource types.
	ResourceType string `json:"resource_type,omitempty"`

	// FirstFailed is when the SOURCE says this alert started failing (e.g. a monitoring
	// source's last_changed field), not when the control plane first heard about it — those can diverge
	// if a worker was disconnected, the control plane restarted, or ingestion lagged.
	// ISO8601, omitted if the source doesn't track it. Provenance only — does not drive
	// the control plane's own recheck/retry state machine, which times itself
	// independently against Contract.Alerts.
	FirstFailed string `json:"first_failed,omitempty"`

	// FailCount is the source's own consecutive-failure count for this alert (a.k.a.
	// flap/occurrence count) — how long this has been broken by the source's own
	// measure, independent of the control plane's own retry counting after the incident
	// was raised. Omitted if the source doesn't track it.
	FailCount int `json:"fail_count,omitempty"`

	// Properties holds resource_type-specific enrichment — its content depends on
	// ResourceType, same slot for every type rather than a new field per type (mirrors
	// ARM's properties-varies-by-type convention). Only device fields exist today;
	// nil when the source has nothing to report for this resource type. If a second
	// resource type needs its own enrichment later, this should become json.RawMessage
	// decoded per resource_type rather than growing ResourceProperties to cover every
	// type in one struct.
	Properties *ResourceProperties `json:"properties,omitempty"`
}

// ResourceProperties is device-specific enrichment (ResourceType == "device" today —
// "device" here means any monitored node: server, switch, router, host, not network
// hardware specifically). Not applicable to port/sensor alerts, which carry
// no Properties at all rather than an empty/zero-valued one.
type ResourceProperties struct {
	FQDN     string `json:"fqdn,omitempty"`
	IP       string `json:"ip,omitempty"`
	Vendor   string `json:"vendor,omitempty"`
	Hardware string `json:"hardware,omitempty"`
	Location string `json:"location,omitempty"`

	// Extra is a free-form escape hatch for source-specific enrichment that doesn't fit
	// the named fields above (e.g. a NetBox worker attaching its last few journal
	// entries). Keeping FQDN/IP/Vendor/Hardware/Location as a known, stable vocabulary
	// every worker/UI can rely on, while Extra lets one worker attach its own
	// domain-specific detail without every worker having to agree on a shared schema for
	// it, or the control plane ever needing to know it exists. Omitted entirely when a
	// worker has nothing extra to report — not present as an empty map.
	Extra map[string]string `json:"extra,omitempty"`
}

// AlertPolicy is the recheck policy a worker declares for the alerts it publishes —
// how long the control plane should wait between rechecks and how many rechecks to
// attempt before an unrecovered alert becomes an incident. See Contract.Alerts.
// Description is the worker's own explanation of these numbers (why this cadence, what
// it's checking) — same (value, description) shape as Command and
// TriageOutcomeDescriptor, so the control plane never has to invent its own text for
// this contract the way it does for every other one.
type AlertPolicy struct {
	// RecheckIntervalSeconds/MaxRetries are the worker-wide default, always required (both
	// above zero), even when every alert has a declared type: they cover untyped alerts and
	// types the manifest doesn't declare yet, and floor every type's own timing.
	RecheckIntervalSeconds int    `json:"recheck_interval_seconds"`
	MaxRetries             int    `json:"max_retries"`
	Description            string `json:"description,omitempty"`

	// Types lists the kinds of alert this worker raises. Omitted for a worker that doesn't
	// distinguish them. A worker whose source defines its own alert kinds (e.g. a monitoring
	// system's configured alert checkers) builds this list when it builds its manifest.
	Types []AlertTypeEntry `json:"types,omitempty"`
}

// AlertTypeEntry is one kind of alert a worker raises — what AlertCard.Type names. The
// control plane lists these so a person switches each one on or off and sees what it
// means; anything more for a type (longer timing than declared here, a playbook) is the
// control plane's setting, never the worker's.
type AlertTypeEntry struct {
	Type         string `json:"type"`                    // key, lower snake case: "unlisted_node"
	Name         string `json:"name"`                    // shown to people: "Unlisted node"
	Description  string `json:"description"`             // what it means and what clears it — required
	ResourceType string `json:"resource_type,omitempty"` // same vocabulary as AlertCard.ResourceType
	Severity     string `json:"severity,omitempty"`      // default when a card leaves Severity empty: low | medium | high | critical

	// This type's own timing. Zero means the worker default. Never less than the default
	// (Validate rejects a shorter one, and TimingFor never returns one) and never more than
	// MaxAlertRecheckIntervalSeconds / MaxAlertRetries.
	RecheckIntervalSeconds int `json:"recheck_interval_seconds,omitempty"`
	MaxRetries             int `json:"max_retries,omitempty"`
}

// The longest recheck timing an alert contract may declare — the same caps Console puts on
// its own alert rules. A rule can only lengthen a worker's timing, never shorten it, so
// anything past these could never be brought back down.
const (
	MaxAlertRecheckIntervalSeconds = 7 * 24 * 60 * 60
	MaxAlertRetries                = 100
)

var alertTypeKey = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

var alertSeverities = map[string]bool{"low": true, "medium": true, "high": true, "critical": true}

// Validate checks the policy as a worker declares it: the default timing is set and within
// the caps, and every type has a well-formed, unique key, a name, a description, a known
// severity (if any) and timing between the default and the caps. Router.Serve runs it on
// the worker's own manifest before connecting; the control plane should run it on what it
// receives.
func (p AlertPolicy) Validate() error {
	if p.RecheckIntervalSeconds <= 0 || p.MaxRetries <= 0 {
		return errors.New("alert contract: recheck_interval_seconds and max_retries must both be above zero")
	}
	if p.RecheckIntervalSeconds > MaxAlertRecheckIntervalSeconds || p.MaxRetries > MaxAlertRetries {
		return fmt.Errorf("alert contract: recheck_interval_seconds is capped at %d and max_retries at %d", MaxAlertRecheckIntervalSeconds, MaxAlertRetries)
	}
	seen := make(map[string]bool, len(p.Types))
	for _, t := range p.Types {
		if !alertTypeKey.MatchString(t.Type) {
			return fmt.Errorf("alert type %q: key must be lower snake case, starting with a letter", t.Type)
		}
		if seen[t.Type] {
			return fmt.Errorf("alert type %q: declared twice", t.Type)
		}
		seen[t.Type] = true
		if t.Name == "" {
			return fmt.Errorf("alert type %q: name is required", t.Type)
		}
		if t.Description == "" {
			return fmt.Errorf("alert type %q: description is required", t.Type)
		}
		if t.Severity != "" && !alertSeverities[t.Severity] {
			return fmt.Errorf("alert type %q: severity %q must be low, medium, high or critical", t.Type, t.Severity)
		}
		if t.RecheckIntervalSeconds < 0 || t.MaxRetries < 0 {
			return fmt.Errorf("alert type %q: timing can't be negative", t.Type)
		}
		if t.RecheckIntervalSeconds != 0 && t.RecheckIntervalSeconds < p.RecheckIntervalSeconds {
			return fmt.Errorf("alert type %q: recheck_interval_seconds %d is shorter than the worker default %d", t.Type, t.RecheckIntervalSeconds, p.RecheckIntervalSeconds)
		}
		if t.MaxRetries != 0 && t.MaxRetries < p.MaxRetries {
			return fmt.Errorf("alert type %q: max_retries %d is fewer than the worker default %d", t.Type, t.MaxRetries, p.MaxRetries)
		}
		if t.RecheckIntervalSeconds > MaxAlertRecheckIntervalSeconds || t.MaxRetries > MaxAlertRetries {
			return fmt.Errorf("alert type %q: recheck_interval_seconds is capped at %d and max_retries at %d", t.Type, MaxAlertRecheckIntervalSeconds, MaxAlertRetries)
		}
	}
	return nil
}

// TimingFor returns the recheck timing for an alert of the given type: the type's own where
// it sets a longer one, the worker default otherwise — the default is a floor even for a
// policy nobody validated. declared is false for an empty or undeclared type, which still
// gets the default — an alert is never dropped for its type.
func (p AlertPolicy) TimingFor(alertType string) (intervalSeconds, maxRetries int, declared bool) {
	intervalSeconds, maxRetries = p.RecheckIntervalSeconds, p.MaxRetries
	if alertType == "" {
		return intervalSeconds, maxRetries, false
	}
	for _, t := range p.Types {
		if t.Type != alertType {
			continue
		}
		intervalSeconds = max(intervalSeconds, t.RecheckIntervalSeconds)
		maxRetries = max(maxRetries, t.MaxRetries)
		return intervalSeconds, maxRetries, true
	}
	return intervalSeconds, maxRetries, false
}

// AlertRecheckResult is the Data payload returned by an "alert_recheck" command — the
// control plane's active follow-up check on a still-open incident. Cleared true means
// the worker no longer sees this alert_id as failing.
type AlertRecheckResult struct {
	Cleared bool `json:"cleared"`
}
