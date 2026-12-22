package provision

import (
	"crypto/sha256"
	"encoding/hex"
	"os/exec"
	"strings"
	"testing"
)

const testSHA = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestBootstrapKeyLineRoundTrip(t *testing.T) {
	line, err := BootstrapKeyLine(edKey, testSHA, "b-1")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(line, `restrict,command="echo `+BootstrapStartedMarker+`; `) || !strings.HasSuffix(line, " provision-bootstrap-b-1") {
		t.Errorf("unexpected line: %s", line)
	}
	if len(line) > 512 {
		t.Errorf("line is %d bytes — keep it well under Proxmox's cloud-init key limit", len(line))
	}
	if err := ParseBootstrapKey(line, "b-1"); err != nil {
		t.Errorf("own line refused: %v", err)
	}
	r, err := ParseBuildRequest(BuildRequest{BuildID: "b-1", BootstrapKey: line}.Params(), nil)
	if err != nil || r.BootstrapKey != line {
		t.Errorf("round trip through params: %v %q", err, r.BootstrapKey)
	}
}

func TestBootstrapKeyRefused(t *testing.T) {
	line, _ := BootstrapKeyLine(edKey, testSHA, "b-1")
	for name, bad := range map[string]string{
		"other build":      line,
		"plain key":        edKey,
		"command changed":  strings.Replace(line, `bash \"$f\"`, `sh -c id`, 1),
		"restrict dropped": strings.TrimPrefix(line, "restrict,"),
		"extra option":     strings.Replace(line, "restrict,", "restrict,port-forwarding,", 1),
		"rsa key":          strings.Replace(line, "ssh-ed25519 ", "ssh-rsa ", 1),
		"trailing junk":    line + " x",
		"second line":      line + "\n" + edKey,
	} {
		build := "b-1"
		if name == "other build" {
			build = "b-2"
		}
		if err := ParseBootstrapKey(bad, build); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ParseBuildRequest(map[string]string{"bootstrap_key": line}, nil); err == nil {
		t.Error("bootstrap_key without build_id accepted")
	}
	if _, err := BootstrapKeyLine(edKey, "ABC", "b-1"); err == nil {
		t.Error("bad SHA accepted")
	}
}

// TestBootstrapCommandRuns runs the forced command the way sshd would (bash -c, script on stdin):
// the pinned script runs, any other is refused without running.
func TestBootstrapCommandRuns(t *testing.T) {
	if _, err := exec.LookPath("sha256sum"); err != nil {
		t.Skip("sha256sum not installed")
	}
	script := "echo ran-ok\n"
	sum := sha256.Sum256([]byte(script))
	line, err := BootstrapKeyLine(edKey, hex.EncodeToString(sum[:]), "b-1")
	if err != nil {
		t.Fatal(err)
	}
	cmd := strings.ReplaceAll(strings.TrimPrefix(strings.SplitN(line, `" ssh-ed25519`, 2)[0], `restrict,command="`), `\"`, `"`)

	run := func(stdin string) (string, error) {
		c := exec.Command("bash", "-c", cmd)
		c.Stdin = strings.NewReader(stdin)
		out, err := c.CombinedOutput()
		return string(out), err
	}
	out, err := run(script)
	if err != nil || out != BootstrapStartedMarker+"\nran-ok\n" {
		t.Errorf("pinned script: %v %q", err, out)
	}
	out, err = run("echo should-not-run\n")
	if err == nil || strings.Contains(out, "should-not-run") {
		t.Errorf("other script: err=%v out=%q", err, out)
	}
}
