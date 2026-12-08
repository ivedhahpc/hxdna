package provision

import (
	"encoding/base64"
	"fmt"
	"regexp"
	"strings"
)

// The bootstrap key: a one-time key Provision puts on a new VM so its script worker can log in
// once, after the VM boots, and make it ready for scripts (the machine setup). The key can't run
// anything else: its authorized_keys line forces one command, which reads a script on stdin and runs
// it only if its SHA-256 is the one pinned in the line — so what runs is decided by Provision, which
// built the line, not by the worker that logs in. The setup deletes the line again (it ends with
// BootstrapComment), so the key works once.
//
// The private half is never stored: Provision keeps it in memory for the build and sends it to the
// worker for that one login, as it does with every script run's throwaway key.

// BootstrapStartedMarker is the first line the forced command prints, so the worker can tell "the
// script started" from "never got in" — the same marker nex-worker's run_script uses.
const BootstrapStartedMarker = "__nex_worker_started__"

// bootstrapCommandFormat is the forced command, %s being the script's SHA-256 (hex). It runs as the
// login user (the image's default user, who has sudo); the setup asks sudo for what needs root.
const bootstrapCommandFormat = bootstrapCommandHead + `%s" ] && bash "$f"; r=$?; rm -f "$f"; exit $r`

// bootstrapCommandHead is the forced command up to the pinned SHA-256.
const bootstrapCommandHead = `echo ` + BootstrapStartedMarker + `; f=$(mktemp) && cat >"$f" && [ "$(sha256sum "$f" | cut -d" " -f1)" = "`

// BootstrapComment is how the line ends: the setup finds and deletes it by this.
func BootstrapComment(buildID string) string { return "provision-bootstrap-" + buildID }

var (
	sha256Hex       = regexp.MustCompile(`^[0-9a-f]{64}$`)
	bootstrapBuild  = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
	bootstrapLineRe = regexp.MustCompile(`^restrict,command="(.+)" (ssh-ed25519 [A-Za-z0-9+/=]+) provision-bootstrap-([A-Za-z0-9-]{1,64})$`)
)

// BootstrapKeyLine is the authorized_keys line for a bootstrap key: restrict (no pty, forwarding or
// agent), the forced command pinned to scriptSHA256, the ed25519 public key ("ssh-ed25519 AAAA…"),
// and BootstrapComment(buildID).
func BootstrapKeyLine(publicKey, scriptSHA256, buildID string) (string, error) {
	f := strings.Fields(publicKey)
	if len(f) < 2 || f[0] != "ssh-ed25519" {
		return "", fmt.Errorf("bootstrap key must be an ssh-ed25519 public key")
	}
	if blob, err := base64.StdEncoding.DecodeString(f[1]); err != nil || blobType(blob) != f[0] {
		return "", fmt.Errorf("bootstrap key is malformed")
	}
	if !sha256Hex.MatchString(scriptSHA256) {
		return "", fmt.Errorf("bootstrap script SHA-256 must be 64 lowercase hex characters")
	}
	if !bootstrapBuild.MatchString(buildID) {
		return "", fmt.Errorf("bootstrap build ID %q is not valid", buildID)
	}
	cmd := strings.ReplaceAll(fmt.Sprintf(bootstrapCommandFormat, scriptSHA256), `"`, `\"`)
	return `restrict,command="` + cmd + `" ` + f[0] + " " + f[1] + " " + BootstrapComment(buildID), nil
}

// ParseBootstrapKey accepts only a line BootstrapKeyLine would build for buildID — the worker's
// check that what it puts on the VM is a key locked to one pinned script, nothing broader.
func ParseBootstrapKey(line, buildID string) error {
	m := bootstrapLineRe.FindStringSubmatch(strings.TrimSpace(line))
	if m == nil {
		return fmt.Errorf("bootstrap_key is not a bootstrap key line")
	}
	if m[3] != buildID {
		return fmt.Errorf("bootstrap_key is for build %q, not %q", m[3], buildID)
	}
	rest, ok := strings.CutPrefix(strings.ReplaceAll(m[1], `\"`, `"`), bootstrapCommandHead)
	if !ok || len(rest) < 64 {
		return fmt.Errorf("bootstrap_key's command is not the bootstrap command")
	}
	want, err := BootstrapKeyLine(m[2], rest[:64], buildID)
	if err != nil {
		return fmt.Errorf("bootstrap_key: %w", err)
	}
	if want != strings.TrimSpace(line) {
		return fmt.Errorf("bootstrap_key's command is not the bootstrap command")
	}
	return nil
}
