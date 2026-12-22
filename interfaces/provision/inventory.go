package provision

import (
	"encoding/json"
	"fmt"
	"github.com/ivedhahpc/hxdna/worker"
)

// The Inventory contract: "what exists, in what state, with which labels". A worker that can
// enumerate the things it manages implements one read-only command, list_inventory, and
// declares InventoryContract in its manifest (SetInventoryContract). Provision compares the
// answer with its own records to show a fleet and flag drift. Kind-specific detail (a VM's
// size) rides in Details (VMDetails for KindVM).

// InventoryCommandKey is the command every InventoryContract worker registers.
const InventoryCommandKey = "list_inventory"

// InventoryContractVersion is the InventoryContract version this package describes.
const InventoryContractVersion = 1

// InventoryContract is the manifest section of a worker that implements list_inventory.
type InventoryContract struct {
	Version int `json:"version"`
	// Kinds are the kinds of item this worker lists, e.g. ["vm"] or ["server"].
	Kinds []string `json:"kinds"`
}

// InventoryItem is one thing a worker manages, as the platform reports it now.
type InventoryItem struct {
	Kind      string   `json:"kind"`
	ID        string   `json:"id"` // the platform's own stable ID
	Name      string   `json:"name"`
	State     string   `json:"state"`
	Addresses []string `json:"addresses,omitempty"`
	// Labels are what the platform carries on the item (tags, notes keys), e.g. the build
	// that made it — the link back to the control plane's records.
	Labels  map[string]string `json:"labels,omitempty"`
	Details json.RawMessage   `json:"details,omitempty"`
}

// InventoryResult is list_inventory's Data.
type InventoryResult struct {
	Items []InventoryItem `json:"items"`
}

// InventoryExtension is the key InventoryContract is stored under in worker.Manifest.Extensions.
const InventoryExtension = "provision.inventory"

// SetInventoryContract stores c in m.Extensions.
func SetInventoryContract(m *worker.Manifest, c InventoryContract) error {
	if c.Version == 0 {
		c.Version = InventoryContractVersion
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if m.Extensions == nil {
		m.Extensions = map[string]json.RawMessage{}
	}
	m.Extensions[InventoryExtension] = raw
	return nil
}

// InventoryContractOf reads a worker's InventoryContract from its manifest; nil when it
// declares none.
func InventoryContractOf(m worker.Manifest) (*InventoryContract, error) {
	raw, ok := m.Extensions[InventoryExtension]
	if !ok {
		return nil, nil
	}
	var c InventoryContract
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, fmt.Errorf("provision: bad %s in manifest: %w", InventoryExtension, err)
	}
	return &c, nil
}
