package hxdna

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"
)

// RequestIDHeader is the NATS message header the control plane puts a command's run-level
// request ID in (a triage, a resolve, a chat question). The router logs it on that command's
// lines; it is separate from HxCommand.RequestID, which is unique per command.
const RequestIDHeader = "X-Request-ID"

// HxCommand is the standard payload the control plane sends over NATS
// to instruct a worker to perform an action. See: EIP Command Message.
type HxCommand struct {
	CommandKey string            `json:"command_key"`
	RequestID  string            `json:"request_id"`
	TicketID   string            `json:"ticket_id"`
	ResourceID string            `json:"resource_id"`
	Params     map[string]string `json:"params,omitempty"`
	// ResourceContext carries optional pre-command enrichment data (e.g. a CMDB/topology
	// lookup) the control plane gathered before dispatching this command — raw JSON so
	// each worker decodes it into its own typed struct, same idiom as TriageResponse.Evidence.
	// Omitted entirely for workers/commands that don't use it — nothing about existing
	// unmarshaling changes when this field is absent.
	ResourceContext json.RawMessage `json:"resource_context,omitempty"`
}

// HxResult is the response a worker publishes back after executing an HxCommand.
type HxResult struct {
	RequestID string          `json:"request_id"`
	Success   bool            `json:"success"`
	Data      json.RawMessage `json:"data,omitempty"`
	Error     string          `json:"error,omitempty"`
	// Failure classifies a failed command (see FailureKind); empty when the handler didn't.
	Failure    FailureKind `json:"failure,omitempty"`
	ExecutedAt time.Time   `json:"executed_at"`
}

// ToJSON serialises the result for NATS publishing.
// If serialisation fails (e.g. Data holds an unmarshallable type), it returns
// a safe error result so the control plane always receives a valid response.
func (r HxResult) ToJSON() []byte {
	b, err := json.Marshal(r)
	if err != nil {
		fallback := HxResult{
			RequestID:  r.RequestID,
			Success:    false,
			Error:      "result serialisation failed: " + err.Error(),
			Failure:    FailureTerminal,
			ExecutedAt: r.ExecutedAt,
		}
		b, _ = json.Marshal(fallback)
	}
	return b
}

// Handler is a deterministic command executor.
// It receives the full HxCommand and returns structured data or an error.
// Triage handlers may include deterministic classification logic (see TriageOutcome).
// Resolver/action handlers must remain side-effect-only executors.
type Handler func(cmd HxCommand) (any, error)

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

// PlaybookContract is the Playbook pipeline's contract, alongside TriageContract/
// ResolverContract (Service Broker), Commands with Kind "ask" (Ask), LookupContract (Lookup),
// DiagnoseContract (Diagnose) and AlertContract (Alerts).
//
// Every playbook step acts on exactly one device: the control plane sends it as
// HxCommand.ResourceID, never as a param, so the key a step runs against never changes from one
// playbook to the next. A fleet-wide command (one that takes no device, e.g. listing every
// unlisted node) is not a playbook step.
//
// A command offered to more than one pipeline (e.g. relisting a node, offered to both the
// resolver and playbooks) is listed in each pipeline's contract. Define its ContractEntry once
// as a variable and reference it from every list — never copy it inline, or the copies drift.
type PlaybookContract struct {
	// Checks are read-only and answer one question: is this device fit for the playbook's
	// actions? Each returns PlaybookCheckResult; the worker decides Passed by its own fixed
	// rules. The control plane reads Passed and nothing else — DisplayName/Description are the
	// worker's own words, shown to people, never interpreted. Leave InputSchema and OutputSchema
	// empty: a check takes only the device, and its result is always PlaybookCheckResult.
	Checks []ContractEntry `json:"checks,omitempty"`
	// Actions change something about the device (relist it, cancel its maintenance, set its
	// status). InputSchema declares only the params beyond the device (e.g. the status to
	// set); an action that needs nothing else declares none.
	Actions []ContractEntry `json:"actions,omitempty"`
}

// PlaybookCheckResult is the Data payload every PlaybookContract check returns.
type PlaybookCheckResult struct {
	// Passed is the verdict, decided by the worker's own fixed rules — the only field the
	// control plane acts on. false stops the device before any action runs.
	Passed bool `json:"passed"`
	// Reason is one line, in the worker's words, saying why — shown to the operator beside the
	// device either way (e.g. "healthy — only spare ports down: eno2").
	Reason string `json:"reason"`
	// Evidence is optional detail behind the verdict, opaque to the control plane — shown to an
	// operator who expands the device, never read.
	Evidence json.RawMessage `json:"evidence,omitempty"`
}

// DiagnoseEntry is one diagnosis a worker offers in its DiagnoseContract. Diagnose is the
// pipeline that answers why a ticket waiting for a person is in that state, once someone asks:
// an operator reviewing it clicks Diagnose, and the control plane runs the entry whose Triggers
// holds the ticket's triage trigger (TriageOutcome.Trigger), from the DiagnoseContract of the
// worker that triaged it, against the ticket's device as HxCommand.ResourceID. Never during
// automated triage — it runs only when someone is there to read it.
//
// A diagnosis walks a fixed chain of yes/no questions the worker answers from evidence by its
// own rules, and stops at a cause or at the first question it can't answer. Read-only, always: it
// runs on demand with no approval, so it never changes anything on the device — fixing is what
// playbooks are for. It returns DiagnosisResult.
//
// A trigger belongs to at most one entry in a worker's DiagnoseContract, and every trigger named
// must be one the worker's triage declares (TriageOutcomeDescriptor.Triggers). An entry with no
// Triggers is reached only through another entry's DiagnosisResult.Next. Its own type, not more
// fields on ContractEntry, so diagnose-only fields can't ride along into another pipeline's list.
type DiagnoseEntry struct {
	ContractEntry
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
	// Next names deeper entries in the same worker's DiagnoseContract (by ActionKey) that could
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

// InputSchema declares the parameters an action or command accepts, as
// param name → human-readable type/description. Shared by CommandMeta and
// ContractEntry so the two declarations cannot drift in shape.
type InputSchema map[string]string

// CommandMeta describes runtime metadata for a command so the control plane
// and resolver AI can reason about safety, ordering, and expected I/O.
type CommandMeta struct {
	Prerequisites []string          `json:"prerequisites,omitempty"`
	InputSchema   InputSchema       `json:"input_schema,omitempty"`
	OutputSchema  map[string]string `json:"output_schema,omitempty"`
	Idempotent    bool              `json:"idempotent"`
}

// Command is a single entry in a worker's capability manifest.
type Command struct {
	Key string `json:"key"`
	// DisplayName is the short, human-facing label for this command in the operator's
	// free-form ask picker (e.g. "Verify Node") — Description is the longer explanation
	// shown alongside it, not instead of it. Optional: omitted (falls back to Description
	// or Key on the control-plane side) for commands that predate this field or aren't
	// picker-facing at all (Kind != "ask"). Mirrors ContractEntry's own
	// DisplayName/Description split above.
	DisplayName string `json:"display_name,omitempty"`
	Description string `json:"description"`
	// Kind is "ask" for a read-only, side-effect-free command a human can invoke
	// directly on demand (e.g. a lookup) — the control plane only offers "ask"
	// commands in its free-form operator lookup surface. Everything else (empty,
	// or any other value) is excluded from that surface, whether it's a real
	// side-effecting action or an internal/system command like ping — Kind only
	// promises "safe to expose to a human ask box", it doesn't otherwise classify
	// the command. Mirrors MCP's resources (application/human-selected, read-only)
	// vs tools (side-effecting) split.
	Kind string      `json:"kind,omitempty"`
	Meta CommandMeta `json:"meta"`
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
	EvidenceFields InputSchema `json:"evidence_fields,omitempty"`

	// Triggers is every TriageOutcome.Trigger this outcome can come with — the specific fault
	// behind it (e.g. outcome maintenance_required, triggers gpus_missing, runpod_service_down).
	// Declared so a DiagnoseEntry can be checked against real triggers, and a renamed trigger
	// can't silently leave its diagnosis unreachable. Optional for a worker with no diagnoses.
	Triggers []string `json:"triggers,omitempty"`
}

// ContractEntry is a single action the worker exposes as a named, selectable
// operation. Triage entries describe evidence-collection commands; resolver entries
// describe executable actions the resolver can dispatch; lookup entries describe
// read-only actions eligible as a step in a saved Lookup chain; playbook entries describe
// the checks and actions a Playbook can run against one device (see PlaybookContract); diagnose
// entries embed it with their own fields (see DiagnoseEntry).
type ContractEntry struct {
	ActionKey   string `json:"action_key"`
	DisplayName string `json:"display_name"`
	Description string `json:"description"`

	// InputSchema declares the parameters this action accepts (populated in
	// ResolverContract, LookupContract and PlaybookContract.Actions entries — triage entries,
	// playbook checks and diagnose entries take no operator-supplied params (a diagnose entry
	// reached through DiagnosisResult.Next gets the earlier result's Detail instead); a playbook
	// action declares only params beyond the device). The control plane renders these as inputs on a call_worker
	// resolution step, the first step of a Lookup chain, or a playbook action, and forwards
	// operator-provided values via HxCommand.Params. Params are always optional at
	// the protocol level — the worker owns defaulting and validation of anything it
	// doesn't receive.
	InputSchema InputSchema `json:"input_schema,omitempty"`

	// OutputSchema declares the fields this action's result contains (populated in
	// ResolverContract, LookupContract and PlaybookContract.Actions entries, same idiom as
	// CommandMeta.OutputSchema for ask-kind commands — never on a playbook check, whose result
	// is always PlaybookCheckResult). Lets the control plane offer a later step's input as a
	// reference to an earlier step's declared output field — e.g. auto-wiring a canonical
	// field like "resource_id" forward without a human having to already know it's there.
	OutputSchema InputSchema `json:"output_schema,omitempty"`

	// PossibleOutcomes is the full set of outcomes this triage entry's command can return
	// (populated in TriageContract entries only — resolver entries execute actions and have no
	// outcome output). Each worker type declares its own vocabulary here, with a description
	// per outcome; the control plane uses the Value to offer a real choice of named outcomes
	// instead of free text that has to coincidentally match whatever string the worker
	// eventually returns.
	PossibleOutcomes []TriageOutcomeDescriptor `json:"possible_outcomes,omitempty"`

	// SensitiveFields names the OutputSchema keys (populated in LookupContract entries only)
	// that carry customer- or environment-identifying data the worker author does not want
	// forwarded to a third-party AI call — e.g. a NetBox lookup's "customer_name" tenant
	// field. The worker is the sole authority on which of its own fields this means, the same
	// way it's the sole authority on OutputSchema's descriptions; nothing here is inferred or
	// validated by hxdna or the control plane. Left nil/omitted, every field is treated as
	// safe to forward. The control plane re-resolves this from the worker's manifest itself
	// at the point it needs to redact — it must never trust a copy of this list handed back
	// to it by a client, since that would let redaction be silently defeated by anything that
	// echoes a stale or edited result back.
	SensitiveFields []string `json:"sensitive_fields,omitempty"`
}

// Manifest is published to the control plane at enrollment and re-announced on every NATS reconnect.
type Manifest struct {
	WorkerType       string          `json:"worker_type"`
	Version          string          `json:"version"`
	Commands         []Command       `json:"commands"`
	TriageContract   []ContractEntry `json:"triage_contract,omitempty"`
	ResolverContract []ContractEntry `json:"resolver_contract,omitempty"`
	// LookupContract declares the actions this worker exposes as eligible steps in a saved
	// Lookup chain — same self-contained shape as ResolverContract (own InputSchema/
	// OutputSchema; ActionKey must still match a real registered handler key, since dispatch
	// is routed by that string — same as ResolverContract, Commands membership is not
	// required, but the declared metadata here is authoritative either way, not the
	// matching Command's Meta if one happens to exist). Deliberately a separate opt-in from
	// Commands' Kind == "ask": that marks a command safe for the operator's own free-form
	// Ask box in the moment, while LookupContract marks it additionally safe to be wired
	// into a saved, unattended chain a human configures once and never revisits. A worker
	// can have ask commands with no LookupContract entry (Ask-only) or vice versa, though in
	// practice most ask commands will want both.
	LookupContract []ContractEntry `json:"lookup_contract,omitempty"`
	// PlaybookContract declares what this worker offers the Playbook pipeline: an operator runs
	// a saved set of steps against one device at a time — read-only checks first, then actions
	// once every check passed. nil (omitted) for a worker with nothing to offer playbooks. See
	// PlaybookContract.
	PlaybookContract *PlaybookContract `json:"playbook_contract,omitempty"`
	// DiagnoseContract declares the diagnoses this worker runs when an operator asks why a
	// ticket is waiting for a person. Empty for a worker with none. See DiagnoseEntry.
	DiagnoseContract []DiagnoseEntry `json:"diagnose_contract,omitempty"`
	// AlertContract declares this worker's recheck policy for the alert->incident pipeline —
	// nil (and omitted from JSON) for workers that don't publish alerts at all.
	// RecheckIntervalSeconds/MaxRetries are the default and the floor: the control plane may
	// wait longer or retry more for some alerts (HelixOps alert rules, e.g. for alerts known
	// to flap), never less — the worker knows how often its source updates and what keeps it
	// under its rate limits. An incident cannot be raised without a valid contract. Types
	// optionally lists the kinds of alert the worker raises, each with its own timing (see
	// AlertTypeEntry); without them, the one default covers every alert. A pointer, not a
	// value, specifically so omitempty works: encoding/json never treats a struct value as
	// "empty", so a value field would always serialize as zeros even when a worker never set it.
	AlertContract *AlertPolicy `json:"alert_contract,omitempty"`

	// EnrichCommandKey names the one Command (must exist in Commands, and should be
	// Kind == "ask" for the same read-only/side-effect-free guarantee) this worker wants
	// used for automated pre-triage enrichment — the control plane calls it with no human
	// present to disambiguate, so it needs one unambiguous answer, not a menu. Declared
	// solely by the worker, same as AlertContract: the worker is the only one who knows
	// which of its ask-safe commands is the right default for unattended use versus one
	// meant for a human to invoke deliberately (e.g. a general lookup vs a specialised
	// trace). Omitted (empty string) for a worker with nothing worth auto-enriching with,
	// or exactly one ask command declared, where there's nothing to disambiguate.
	EnrichCommandKey string `json:"enrich_command_key,omitempty"`

	// MetricsCommandKey names the one Command (must exist in Commands) this worker wants
	// used for automated post-triage metrics push — the control plane calls it with no
	// human present, right after a triage completes, so it needs one unambiguous answer,
	// not a menu. Same shape and reasoning as EnrichCommandKey, but for the opposite
	// direction of data flow (control plane -> worker -> external system, not worker ->
	// control plane): this command is a real side-effecting write (pushes data to an
	// observability backend), so unlike EnrichCommandKey it should NOT be Kind == "ask" —
	// "ask" specifically promises read-only/side-effect-free and is what exposes a command
	// in the operator's free-form ask box, neither of which applies here. Omitted (empty
	// string) for a worker with no metrics-push capability.
	MetricsCommandKey string `json:"metrics_command_key,omitempty"`
	// Program is the worker's program name on its host — the binary and, with a worker repo's
	// `make setup`, its own account (/usr/local/bin/<program>, run as <program>). Not set by the
	// worker: Router.Serve fills it from ServeConfig.ServiceName when it announces, so a control
	// plane can show the exact command for this worker (e.g. Re-enroll). Empty from a worker on
	// an older hxdna, or one that leaves ServiceName unset.
	Program string `json:"program,omitempty"`

	// InventoryContract declares list_inventory (see inventory.go); nil for a worker that
	// lists nothing.
	InventoryContract *InventoryContract `json:"inventory_contract,omitempty"`
	// Extensions carries contracts that belong to one line of business, keyed by name (e.g.
	// "provision.build"), each defined and versioned in its own module (hxdna/provision) —
	// so this core stays free of their words. Read and written only through that module's
	// helpers.
	Extensions map[string]json.RawMessage `json:"extensions,omitempty"`
}

// AlertCard is the payload a worker publishes on hx.agents.{org}.{worker}.alert to
// self-initiate the alert->incident pipeline. Org/worker identity is deliberately not a
// field here — the control plane takes it from the NATS subject instead, so a worker
// can't spoof another org/worker by what it puts in the JSON body.
type AlertCard struct {
	// Type names the kind of alert, one of the worker's AlertContract.Types (e.g.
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
	// independently against AlertContract.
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
// attempt before an unrecovered alert becomes an incident. See Manifest.AlertContract.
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

// The longest recheck timing an alert contract may declare — the same caps HelixOps puts on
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
