package identify

import (
	"testing"

	"github.com/ivedhahpc/hxdna/worker"
)

var netbox = Entry{CommandKey: "identify", System: "netbox", Keys: []KeyScheme{{Scheme: "serial", Strong: true}, {Scheme: "hostname"}}}

func TestEntry(t *testing.T) {
	if err := netbox.Validate(); err != nil {
		t.Fatalf("valid entry refused: %v", err)
	}
	for name, bad := range map[string]Entry{
		"no command": {System: "netbox", Keys: netbox.Keys},
		"no system":  {CommandKey: "identify", Keys: netbox.Keys},
		"no keys":    {CommandKey: "identify", System: "netbox"},
		"twice":      {CommandKey: "identify", System: "netbox", Keys: []KeyScheme{{Scheme: "ip"}, {Scheme: "ip"}}},
	} {
		if bad.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if s, ok := netbox.Strong("serial"); !s || !ok {
		t.Error("serial: declared and strong")
	}
	if _, ok := netbox.Strong("mac"); ok {
		t.Error("mac: not declared")
	}
}

func TestCheckResult(t *testing.T) {
	good := Result{Records: []Record{{LocalID: "812", Keys: []Key{{Scheme: "serial", Value: "SN-9X41K"}}}}}
	if err := netbox.CheckResult(good); err != nil {
		t.Fatalf("good result refused: %v", err)
	}
	for name, bad := range map[string]Result{
		"no local id":    {Records: []Record{{Keys: good.Records[0].Keys}}},
		"no keys":        {Records: []Record{{LocalID: "812"}}},
		"unknown scheme": {Records: []Record{{LocalID: "812", Keys: []Key{{Scheme: "mac", Value: "aa"}}}}},
		"empty value":    {Records: []Record{{LocalID: "812", Keys: []Key{{Scheme: "serial", Value: " "}}}}},
	} {
		if netbox.CheckResult(bad) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestManifestRoundTrip(t *testing.T) {
	var m worker.Manifest
	if e, err := From(m); e != nil || err != nil {
		t.Fatalf("no entry: %v %v", e, err)
	}
	if err := Set(&m, netbox); err != nil {
		t.Fatal(err)
	}
	e, err := From(m)
	if err != nil || e == nil || e.System != "netbox" || len(e.Keys) != 2 {
		t.Fatalf("round trip: %+v %v", e, err)
	}
	if Set(&m, Entry{System: "netbox"}) == nil {
		t.Error("Set accepted an entry with no command")
	}
}

func TestAnswerCheck(t *testing.T) {
	a := Answer{Systems: []SystemRecords{{System: "foreman:dc1", Keys: []KeyScheme{{Scheme: "mac", Strong: true}},
		Records: []Record{{LocalID: "12", Keys: []Key{{Scheme: "mac", Value: "aa:bb"}}}}}}}
	if err := a.Check(); err != nil {
		t.Fatal(err)
	}
	a.Systems[0].Records[0].Keys[0].Scheme = "serial"
	if a.Check() == nil {
		t.Error("undeclared scheme accepted")
	}
	if (Answer{Systems: []SystemRecords{{Keys: a.Systems[0].Keys}}}).Check() == nil {
		t.Error("a system with no name accepted")
	}
}
