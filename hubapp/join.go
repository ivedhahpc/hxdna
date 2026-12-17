package hubapp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Joining the Hub with a join code. A Hub admin makes the code (Manage → Health → Add app) and
// pastes it into the app — its first-start page, or make install. Join reads it, checks it's
// talking to the real Hub (the CA's SHA-256 is in the code), makes the app's key, claims the code
// with what the app proposes (name, slug, launch URL) and waits until the admin approves. The key
// never leaves the app except in the claim; the Hub keeps its hash.

// JoinCodePrefix starts every join code: the format's version.
const JoinCodePrefix = "HUB1."

var (
	// ErrJoinCodeInvalid: the Hub doesn't know the code, or it expired or was already decided.
	ErrJoinCodeInvalid = errors.New("hubapp: the join code is unknown, expired or already used — make a new one in the Hub")
	// ErrJoinDeclined: an admin declined the claim.
	ErrJoinDeclined = errors.New("hubapp: an admin declined this app in the Hub")
	// ErrCAMismatch: the Hub's CA isn't the one the code names — someone in between, or the wrong
	// address. Nothing was sent.
	ErrCAMismatch = errors.New("hubapp: the Hub's certificate doesn't match the join code — nothing was sent")
)

// JoinCode is what a join code carries.
type JoinCode struct {
	HubURL string // the Hub's API, e.g. https://10.0.0.1/api
	CAHash string // SHA-256 (hex) of the Hub's CA certificate (DER); empty for a public certificate or http
	Secret string
}

// ParseJoinCode reads a join code. Spaces and line breaks (from copying) are ignored.
func ParseJoinCode(code string) (*JoinCode, error) {
	code = strings.Join(strings.Fields(code), "")
	body, ok := strings.CutPrefix(code, JoinCodePrefix)
	if !ok {
		return nil, errors.New("hubapp: not a join code (it starts with " + JoinCodePrefix + ")")
	}
	raw, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		return nil, errors.New("hubapp: the join code is cut off or mistyped")
	}
	var c struct {
		U string `json:"u"`
		C string `json:"c"`
		S string `json:"s"`
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, errors.New("hubapp: the join code is cut off or mistyped")
	}
	u, err := url.Parse(c.U)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || c.S == "" {
		return nil, errors.New("hubapp: the join code is incomplete")
	}
	return &JoinCode{HubURL: c.U, CAHash: strings.ToLower(c.C), Secret: c.S}, nil
}

// JoinRequest is what the app proposes. The Hub admin sees all of it before approving.
type JoinRequest struct {
	Name      string // shown in the Hub, e.g. "Network"
	Slug      string // lowercase letters, digits, dashes, e.g. "network-app"
	LaunchURL string // where the Hub sends people to open the app: its /sso-callback
}

// JoinOptions tunes Join. All optional.
type JoinOptions struct {
	// Claimed is called once the claim is in: tell the person to press Approve in the Hub.
	Claimed func()
	// PollEvery is how often Join asks whether the admin decided (default 3 s).
	PollEvery time.Duration
}

// Joined is what the app keeps once it's joined: everything New needs.
type Joined struct {
	HubURL string
	CAPEM  string // empty when the Hub needs no private CA
	AppKey string
}

// Join joins the Hub with code: checks the Hub's CA against the code, claims the code with req
// and a new app key, and waits — until ctx ends — for an admin to approve or decline. A code an
// app claimed but no admin decided can be claimed again (the app restarted): the new key replaces
// the old.
func Join(ctx context.Context, code string, req JoinRequest, opts JoinOptions) (*Joined, error) {
	jc, err := ParseJoinCode(code)
	if err != nil {
		return nil, err
	}
	caPEM, httpClient, err := trustHub(ctx, jc)
	if err != nil {
		return nil, err
	}

	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, fmt.Errorf("hubapp: make app key: %w", err)
	}
	key := hex.EncodeToString(raw)

	c := &Client{base: strings.TrimRight(jc.HubURL, "/") + basePath, http: httpClient}
	claim := map[string]string{
		"secret": jc.Secret, "name": req.Name, "slug": req.Slug, "launch_url": req.LaunchURL, "app_key": key,
	}
	if err := c.do(ctx, http.MethodPost, "/join/claim", nil, claim, nil); err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, ErrJoinCodeInvalid
		}
		return nil, err
	}
	if opts.Claimed != nil {
		opts.Claimed()
	}

	every := opts.PollEvery
	if every <= 0 {
		every = 3 * time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		var st struct {
			Status string `json:"status"`
		}
		err := c.do(ctx, http.MethodPost, "/join/status", nil, map[string]string{"secret": jc.Secret}, &st)
		switch {
		case errors.Is(err, ErrNotFound):
			return nil, ErrJoinCodeInvalid
		case err != nil && !Unreachable(err) && ctx.Err() == nil:
			return nil, err
		case err == nil && st.Status == "approved":
			return &Joined{HubURL: jc.HubURL, CAPEM: caPEM, AppKey: key}, nil
		case err == nil && st.Status == "declined":
			return nil, ErrJoinDeclined
		}
		// Still claimed, or the Hub was briefly unreachable: ask again.
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-t.C:
		}
	}
}

// trustHub works out how to trust the Hub: no TLS (http), the system's CAs (https, no hash), or
// the Hub's own CA — fetched without checking, then checked against the code's hash before
// anything else is sent.
func trustHub(ctx context.Context, jc *JoinCode) (string, *http.Client, error) {
	plain := &http.Client{Timeout: defaultTimeout}
	if !strings.HasPrefix(jc.HubURL, "https://") || jc.CAHash == "" {
		return "", plain, nil
	}
	insecure := &http.Client{Timeout: defaultTimeout, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}, //nolint:gosec // checked against the code's hash below
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(jc.HubURL, "/")+basePath+"/ca", nil)
	if err != nil {
		return "", nil, err
	}
	resp, err := insecure.Do(req)
	if err != nil {
		return "", nil, fmt.Errorf("hubapp: can't reach the Hub at %s: %w", jc.HubURL, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return "", nil, fmt.Errorf("hubapp: read the Hub's CA: %w", err)
	}
	var env struct {
		Data struct {
			CAPEM string `json:"ca_pem"`
		} `json:"data"`
	}
	if resp.StatusCode != http.StatusOK || json.Unmarshal(raw, &env) != nil {
		return "", nil, fmt.Errorf("hubapp: the Hub at %s didn't hand over its CA (HTTP %d) — is it the Hub's address?", jc.HubURL, resp.StatusCode)
	}
	block, _ := pem.Decode([]byte(env.Data.CAPEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return "", nil, ErrCAMismatch
	}
	sum := sha256.Sum256(block.Bytes)
	if hex.EncodeToString(sum[:]) != jc.CAHash {
		return "", nil, ErrCAMismatch
	}
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		return "", nil, ErrCAMismatch
	}
	// From here on, the same trust New(…, WithCA(caPEM)) gives once joined.
	caPEM := string(pem.EncodeToMemory(block))
	tmp := &Client{}
	if err := WithCA([]byte(caPEM))(tmp); err != nil {
		return "", nil, err
	}
	return caPEM, tmp.http, nil
}
