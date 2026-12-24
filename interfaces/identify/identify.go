// Package identify is the identify v1 interface: how Console asks "what do you know as gpu-17?"
// of everything that holds records, so it can link one machine's many names into one resource
// (Console's resource identity; design in docs/vision/2026-12-22-envelope-and-payload.md).
//
// Two kinds of answerer speak it:
//
//   - A worker of Console's declares an Entry in its manifest (Set) and answers its command with
//     a Result. Console asks its own workers directly.
//   - An app answers in the identify v1 room on the Hub (hxdna/hub/appbus): Console uses the room,
//     an app that holds records provides it. POST Path with a Request; the answer is an Answer.
//     The app may ask its own workers (Provision asks each Foreman), which declare the same Entry.
//
// Either way an answer is records and their keys, never business fields: those stay in the system
// that owns them. The answerer, not Console, says which keys are strong.
//
// It is its own module, versioned on its own, so a change here concerns only what speaks identify.
package identify

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/ivedhahpc/hxdna/worker"
)

// Name and Version name the interface, and so its room on the Hub: identify v1.
const (
	Name    = "identify"
	Version = 1
)

// Extension is the key Entry is stored under in a worker's manifest (worker.Manifest.Extensions).
const Extension = "identify/v1"

// Path is where an app in the room takes a Request (POST, JSON), answering with an Answer.
const Path = "/identify"

// Entry declares a worker's identify command and the keys its records carry.
//
// The asker sends CommandKey as an HxCommand whose ResourceID is the name to identify (a hostname
// from a ticket, an IP from an alert…). The worker answers with a Result: every record in System
// the name could mean, each with its keys. Strength is said once, here, never per answer.
type Entry struct {
	// CommandKey is the command to send; it must be one of the manifest's Commands.
	CommandKey string `json:"command_key"`
	// System names the system the records come from, e.g. "netbox". A record is known as
	// System + Record.LocalID, so System must name one instance: an app fronting several (one
	// Foreman per data center) qualifies it in its Answer.
	System string `json:"system"`
	// Keys lists every key scheme the worker reports, and whether each is strong.
	Keys []KeyScheme `json:"keys"`
}

// KeyScheme is one kind of key records carry.
type KeyScheme struct {
	// Scheme names the key: "serial", "mac", "hostname", "ip", "order_number"… Two records match
	// only on the same scheme and value.
	Scheme string `json:"scheme"`
	// Strong: a match on this key alone is proof two records are the same thing (a serial, a
	// MAC), so Console links them by itself. Weak keys (a hostname, an IP) get reused, so a match
	// only suggests a link until a person confirms it. The answerer decides: it knows its system,
	// and Console never needs to know what a server or an order is.
	Strong bool `json:"strong"`
	// Description says what the key is, for the person confirming a link.
	Description string `json:"description,omitempty"`
}

// Result is the Data of a worker's identify command.
type Result struct {
	// Records: every record the name could mean. Empty when nothing is known by it.
	Records []Record `json:"records"`
}

// Record is one record in a system: only how to find it, and its keys.
type Record struct {
	// LocalID is the record's own ID in its system (NetBox device 812 → "812").
	LocalID string `json:"local_id"`
	// Kind is the record's kind as a plain label ("device", "host", "vm", "order"), never
	// interpreted.
	Kind string `json:"kind,omitempty"`
	// URL opens the record in its own system, for a person. Optional.
	URL string `json:"url,omitempty"`
	// Keys are the record's matching keys; every Scheme must be declared.
	Keys []Key `json:"keys"`
}

// Key is one matching key of a record.
type Key struct {
	Scheme string `json:"scheme"`
	Value  string `json:"value"`
}

// Request is what an asker sends an app in the room.
type Request struct {
	// OrganizationID is whose records: the app answers only from that organization's, and only
	// if the organization installed it.
	OrganizationID string `json:"organization_id"`
	// Name is what to identify.
	Name string `json:"name"`
}

// Answer is an app's reply in the room: its records, by system. An app fronting several systems
// (several Foremans) answers one Systems entry for each that knows the name.
type Answer struct {
	Systems []SystemRecords `json:"systems"`
}

// SystemRecords is one system's records and the keys they carry: an Entry and a Result together.
type SystemRecords struct {
	System  string      `json:"system"`
	Keys    []KeyScheme `json:"keys"`
	Records []Record    `json:"records"`
}

// Entry is the system's records' declaration, for checking them (CheckResult, Strong).
func (s SystemRecords) Entry() Entry { return Entry{CommandKey: "-", System: s.System, Keys: s.Keys} }

// Set stores e in m.Extensions. Fails on an invalid entry: a bad contract is the worker's own
// bug, so it refuses to start rather than announce it.
func Set(m *worker.Manifest, e Entry) error {
	if err := e.Validate(); err != nil {
		return err
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if m.Extensions == nil {
		m.Extensions = map[string]json.RawMessage{}
	}
	m.Extensions[Extension] = raw
	return nil
}

// From reads a worker's Entry from its manifest; nil when it declares none.
func From(m worker.Manifest) (*Entry, error) {
	raw, ok := m.Extensions[Extension]
	if !ok {
		return nil, nil
	}
	var e Entry
	if err := json.Unmarshal(raw, &e); err != nil {
		return nil, fmt.Errorf("identify: bad %s in manifest: %w", Extension, err)
	}
	if err := e.Validate(); err != nil {
		return nil, err
	}
	return &e, nil
}

// Validate checks the entry is usable: a command, a system, and named, unique key schemes.
func (e Entry) Validate() error {
	if e.CommandKey == "" {
		return errors.New("identify: command_key is required")
	}
	if strings.TrimSpace(e.System) == "" {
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
func (e Entry) Strong(scheme string) (strong, declared bool) {
	for _, k := range e.Keys {
		if k.Scheme == scheme {
			return k.Strong, true
		}
	}
	return false, false
}

// CheckResult checks an answer against the entry: every record has a LocalID and keys, and every
// key's scheme is declared and has a value.
func (e Entry) CheckResult(r Result) error {
	for i, rec := range r.Records {
		if rec.LocalID == "" {
			return fmt.Errorf("identify: %s record %d has no local_id", e.System, i)
		}
		if len(rec.Keys) == 0 {
			return fmt.Errorf("identify: %s record %s has no keys", e.System, rec.LocalID)
		}
		for _, k := range rec.Keys {
			if _, ok := e.Strong(k.Scheme); !ok {
				return fmt.Errorf("identify: %s record %s has key scheme %q, which isn't declared", e.System, rec.LocalID, k.Scheme)
			}
			if strings.TrimSpace(k.Value) == "" {
				return fmt.Errorf("identify: %s record %s has an empty %s", e.System, rec.LocalID, k.Scheme)
			}
		}
	}
	return nil
}

// Check checks an app's answer: each system is declared properly and its records fit it.
func (a Answer) Check() error {
	for _, s := range a.Systems {
		e := s.Entry()
		if err := e.Validate(); err != nil {
			return err
		}
		if err := e.CheckResult(Result{Records: s.Records}); err != nil {
			return err
		}
	}
	return nil
}
