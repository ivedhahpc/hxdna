package worker

import (
	"encoding/json"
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

// PlaybookContract is the Playbook pipeline's contract: the checks and actions a worker offers
// the playbook engine (hxdna/lib/playbook), which Console and Provision both run. Part of the core
// because more than one app uses it; Console's own pipelines (triage, resolver, lookup,
// diagnose, alerts) are in hxdna/interfaces/ops.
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

// ContractEntry is a single action the worker exposes as a named, selectable operation: the
// checks and actions a Playbook can run against one device (see PlaybookContract), and the
// entries of the contracts that live in their own modules (hxdna/interfaces/ops embeds it in
// its triage, lookup and diagnose entries, and uses it as is for resolver entries).
type ContractEntry struct {
	ActionKey   string `json:"action_key"`
	DisplayName string `json:"display_name"`
	Description string `json:"description"`

	// InputSchema declares the parameters this action accepts (populated in
	// resolver, lookup and playbook action entries — triage entries,
	// playbook checks and diagnose entries take no operator-supplied params (a diagnose entry
	// reached through DiagnosisResult.Next gets the earlier result's Detail instead); a playbook
	// action declares only params beyond the device). The control plane renders these as inputs on a call_worker
	// resolution step, the first step of a Lookup chain, or a playbook action, and forwards
	// operator-provided values via HxCommand.Params. Params are always optional at
	// the protocol level — the worker owns defaulting and validation of anything it
	// doesn't receive.
	InputSchema InputSchema `json:"input_schema,omitempty"`

	// OutputSchema declares the fields this action's result contains (populated in
	// resolver, lookup and playbook action entries, same idiom as
	// CommandMeta.OutputSchema for ask-kind commands — never on a playbook check, whose result
	// is always PlaybookCheckResult). Lets the control plane offer a later step's input as a
	// reference to an earlier step's declared output field — e.g. auto-wiring a canonical
	// field like "resource_id" forward without a human having to already know it's there.
	OutputSchema InputSchema `json:"output_schema,omitempty"`
}

// Manifest is published to the control plane at enrollment and re-announced on every NATS reconnect.
// It says only what the platform needs: the worker's commands and its playbook steps. Every
// contract that belongs to one app or line of business rides in Extensions.
type Manifest struct {
	WorkerType string    `json:"worker_type"`
	Version    string    `json:"version"`
	Commands   []Command `json:"commands"`
	// PlaybookContract declares what this worker offers the Playbook pipeline: an operator runs
	// a saved set of steps against one device at a time — read-only checks first, then actions
	// once every check passed. nil (omitted) for a worker with nothing to offer playbooks. See
	// PlaybookContract.
	PlaybookContract *PlaybookContract `json:"playbook_contract,omitempty"`
	// Program is the worker's program name on its host — the binary and, with a worker repo's
	// `make setup`, its own account (/usr/local/bin/<program>, run as <program>). Not set by the
	// worker: Router.Serve fills it from ServeConfig.ServiceName when it announces, so a control
	// plane can show the exact command for this worker (e.g. Re-enroll). Empty from a worker on
	// an older hxdna, or one that leaves ServiceName unset.
	Program string `json:"program,omitempty"`
	// Extensions carries the contracts that belong to one app or line of business, keyed by
	// name and version (e.g. "ops/v1" for Console's, "provision.build" for Provision's), each
	// defined and versioned in its own module (hxdna/interfaces/ops, hxdna/interfaces/provision) — so this
	// core stays free of their words. Read and written only through that module's helpers.
	Extensions map[string]json.RawMessage `json:"extensions,omitempty"`
}
