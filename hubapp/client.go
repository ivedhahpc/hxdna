// Package hubapp is an app's side of the Hub contract (v1): signing people in through the Hub,
// checking they still have access, verifying their API tokens, looking up people and
// organizations, deciding access requests, and reporting the app's manifest and heartbeat.
//
// The contract is docs/architecture/hub-contract.md in the hive docs repo. Every call goes from
// the app to the Hub, under /hub/v1, with the app's key; the Hub never calls the app.
//
// Standard library only, so any Go app — ours or a vendor's — can use it without pulling in
// anything else.
package hubapp

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ContractVersion is the Hub contract version this package speaks.
const ContractVersion = "1.1"

const (
	basePath       = "/hub/v1"
	defaultTimeout = 10 * time.Second
	maxBody        = 4 << 20
)

// Client calls one Hub as one app. Safe for concurrent use.
type Client struct {
	base string
	key  string
	http *http.Client
}

// Option changes how New builds a Client.
type Option func(*Client) error

// WithCA trusts this PEM certificate authority (as well as the system's) — for a Hub reached
// over a private CA.
func WithCA(pem []byte) Option {
	return func(c *Client) error {
		if len(bytes.TrimSpace(pem)) == 0 {
			return nil
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return errors.New("hubapp: no certificate found in CA PEM")
		}
		c.http = &http.Client{
			Timeout:   defaultTimeout,
			Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}},
		}
		return nil
	}
}

// WithHTTPClient uses this http.Client (its timeout, transport…) for every call.
func WithHTTPClient(h *http.Client) Option {
	return func(c *Client) error {
		if h == nil {
			return errors.New("hubapp: nil http client")
		}
		c.http = h
		return nil
	}
}

// New returns a Client for the Hub at hubURL (e.g. https://hub.example.com), authenticating as
// the app whose key is appKey.
func New(hubURL, appKey string, opts ...Option) (*Client, error) {
	u, err := url.Parse(strings.TrimSpace(hubURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("hubapp: hub URL must be http(s)://host, got %q", hubURL)
	}
	if strings.TrimSpace(appKey) == "" {
		return nil, errors.New("hubapp: app key is required")
	}
	c := &Client{
		base: strings.TrimRight(u.String(), "/") + basePath,
		key:  strings.TrimSpace(appKey),
		http: &http.Client{Timeout: defaultTimeout},
	}
	for _, opt := range opts {
		if err := opt(c); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// ─── Errors ─────────────────────────────────────────────────────────────────

var (
	// ErrUnauthorized: the Hub didn't accept the app key (unknown, expired, or the app disabled),
	// or — from RedeemSignIn — the launch code was invalid, expired or already used.
	ErrUnauthorized = errors.New("hubapp: unauthorized")
	// ErrNotFound: no such person, request or token for this app.
	ErrNotFound = errors.New("hubapp: not found")
	// ErrConflict: the change isn't allowed in the current state (request not pending, OWNER).
	ErrConflict = errors.New("hubapp: conflict")
	// ErrInvalid: the Hub refused the request as malformed (400).
	ErrInvalid = errors.New("hubapp: invalid request")
)

// Error is a Hub answer that wasn't a success. It matches ErrUnauthorized, ErrNotFound,
// ErrConflict or ErrInvalid with errors.Is, by HTTP status.
type Error struct {
	Status    int
	Code      string
	Message   string
	RequestID string
}

func (e *Error) Error() string {
	msg := e.Message
	if msg == "" {
		msg = http.StatusText(e.Status)
	}
	return fmt.Sprintf("hubapp: hub answered %d %s: %s", e.Status, e.Code, msg)
}

func (e *Error) Is(target error) bool {
	switch target {
	case ErrUnauthorized:
		return e.Status == http.StatusUnauthorized
	case ErrNotFound:
		return e.Status == http.StatusNotFound
	case ErrConflict:
		return e.Status == http.StatusConflict
	case ErrInvalid:
		return e.Status == http.StatusBadRequest
	}
	return false
}

// envelope is the Hub's response wrapper.
type envelope struct {
	Message   string          `json:"message"`
	RequestID string          `json:"requestId"`
	Code      string          `json:"code"`
	Data      json.RawMessage `json:"data"`
}

// do sends one call and decodes data into out (when out is non-nil).
func (c *Client) do(ctx context.Context, method, path string, query url.Values, body, out any) error {
	target := c.base + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("hubapp: encode request: %w", err)
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, rd)
	if err != nil {
		return fmt.Errorf("hubapp: build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.key)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("hubapp: %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return fmt.Errorf("hubapp: read answer: %w", err)
	}

	var env envelope
	_ = json.Unmarshal(raw, &env) // a non-JSON error page still gives a status below
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return &Error{Status: resp.StatusCode, Code: env.Code, Message: env.Message, RequestID: env.RequestID}
	}
	if out == nil || len(env.Data) == 0 || string(env.Data) == "null" {
		return nil
	}
	if err := json.Unmarshal(env.Data, out); err != nil {
		return fmt.Errorf("hubapp: decode answer: %w", err)
	}
	return nil
}

// ─── Shapes ─────────────────────────────────────────────────────────────────

// Roles a person can hold in an app. OWNER is set at install and never through the contract.
const (
	RoleOwner    = "OWNER"
	RoleAdmin    = "ADMIN"
	RoleOperator = "OPERATOR"
	RoleObserver = "OBSERVER"
)

// PersonRef is a person in a sign-in, token or access-request answer.
type PersonRef struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Email string `json:"email"`
}

// OrganizationRef is an organization in a sign-in or token answer.
type OrganizationRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Display is the person's look in the Hub at launch, so the app can match it. Don't store it.
type Display struct {
	DarkMode bool   `json:"dark_mode"`
	FontSize string `json:"font_size"`
}

// SignIn is who is signing in.
type SignIn struct {
	Person       PersonRef       `json:"person"`
	Organization OrganizationRef `json:"organization"`
	Role         string          `json:"role"`
	Display      Display         `json:"display"`
}

// Access says whether a person still has access to this app in an organization.
type Access struct {
	Active bool   `json:"active"`
	Role   string `json:"role,omitempty"`
}

// TokenIdentity is who a personal API token acts as, with their role in this app.
type TokenIdentity struct {
	Person       PersonRef       `json:"person"`
	Organization OrganizationRef `json:"organization"`
	Role         string          `json:"role"`
}

// Organization is an organization that installed this app.
type Organization struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	IsHubOperator bool   `json:"is_hub_operator"`
}

// Person is one of this app's subscribers who still has access.
type Person struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Email     string     `json:"email"`
	Role      string     `json:"role"`
	GrantedAt *time.Time `json:"granted_at,omitempty"`
}

// AccessRequest is a request for this app waiting for its decision.
type AccessRequest struct {
	ID             string     `json:"id"`
	Person         PersonRef  `json:"person"`
	OrganizationID string     `json:"organization_id"`
	Status         string     `json:"status"`
	RequestedAt    *time.Time `json:"requested_at,omitempty"`
}

// Manifest is what the app says about itself at every start.
type Manifest struct {
	Description string   `json:"description,omitempty"`
	Version     string   `json:"version,omitempty"`
	Permissions []string `json:"permissions,omitempty"`
	// For links with other apps (link.go). APIURL is where other apps reach this app's API, and
	// CAPEM the CA its HTTPS certificate is signed with (empty for a public certificate). Provides
	// and Uses are the interfaces it offers other apps and the ones it needs from them.
	APIURL   string      `json:"api_url,omitempty"`
	CAPEM    string      `json:"ca_pem,omitempty"`
	Provides []Interface `json:"provides,omitempty"`
	Uses     []Interface `json:"uses,omitempty"`
}

// ManifestResult is the Hub's answer: its own contract version and the permissions it kept.
type ManifestResult struct {
	ContractVersion string   `json:"contract_version"`
	Permissions     []string `json:"permissions"`
}

// Heartbeat statuses.
const (
	StatusOK       = "ok"
	StatusDegraded = "degraded"
)

// Heartbeat is the app's periodic "still here".
type Heartbeat struct {
	Version string `json:"version,omitempty"`
	Status  string `json:"status"`
	Detail  string `json:"detail,omitempty"`
	// Links says how each of this app's links works from its side (link.go).
	Links []LinkHealth `json:"links,omitempty"`
}

// InstallProof is the Hub's short-lived, single-use word that an organization installed an app,
// for the app to hand to another app (Ops Console, when the app enrolls to get work). Opaque.
type InstallProof struct {
	Proof     string    `json:"proof"`
	ExpiresAt time.Time `json:"expires_at"`
}

// AppRef is an app in the Hub.
type AppRef struct {
	ID   string `json:"id"`
	Slug string `json:"slug"`
	Name string `json:"name"`
}

// VerifiedInstall is what a proof says, once the Hub has checked it: this app was installed by
// this organization.
type VerifiedInstall struct {
	App          AppRef          `json:"app"`
	Organization OrganizationRef `json:"organization"`
}

// ─── Calls ──────────────────────────────────────────────────────────────────

// RedeemSignIn trades the one-time code the Hub put on the app's launch URL (?code=) for who is
// signing in. ErrUnauthorized when the code is invalid, expired or already used.
func (c *Client) RedeemSignIn(ctx context.Context, code string) (*SignIn, error) {
	var out SignIn
	if err := c.do(ctx, http.MethodPost, "/sign-ins/redeem", nil, map[string]string{"code": code}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// CheckAccess asks whether a person still has access in an organization. Most apps use
// Gate.Session instead, which calls this at most every 5 minutes per person.
func (c *Client) CheckAccess(ctx context.Context, personID, organizationID string) (*Access, error) {
	var out Access
	body := map[string]string{"person_id": personID, "organization_id": organizationID}
	if err := c.do(ctx, http.MethodPost, "/access/check", nil, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// VerifyToken checks a personal API token made for this app. ErrNotFound when it's unknown,
// revoked, expired, made for another app, or its owner no longer has access. Gate.Token caches
// answers for 60 s.
func (c *Client) VerifyToken(ctx context.Context, token string) (*TokenIdentity, error) {
	var out TokenIdentity
	if err := c.do(ctx, http.MethodPost, "/tokens/verify", nil, map[string]string{"token": token}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Organizations lists the organizations that installed this app.
func (c *Client) Organizations(ctx context.Context) ([]Organization, error) {
	var out []Organization
	if err := c.do(ctx, http.MethodGet, "/organizations", nil, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// People lists this app's subscribers in an organization who still have access.
func (c *Client) People(ctx context.Context, organizationID string) ([]Person, error) {
	var out []Person
	q := url.Values{"organization_id": {organizationID}}
	if err := c.do(ctx, http.MethodGet, "/people", q, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// Person returns one subscriber, or ErrNotFound.
func (c *Client) Person(ctx context.Context, organizationID, personID string) (*Person, error) {
	var out Person
	q := url.Values{"organization_id": {organizationID}}
	if err := c.do(ctx, http.MethodGet, "/people/"+url.PathEscape(personID), q, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// SetPersonRole changes a subscriber's role (ADMIN, OPERATOR or OBSERVER; never to or from OWNER).
func (c *Client) SetPersonRole(ctx context.Context, organizationID, personID, role string) (*Person, error) {
	var out Person
	body := map[string]string{"organization_id": organizationID, "role": role}
	if err := c.do(ctx, http.MethodPatch, "/people/"+url.PathEscape(personID), nil, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RemovePerson removes a subscriber's access to this app. Not an error if they weren't one.
func (c *Client) RemovePerson(ctx context.Context, organizationID, personID string) error {
	q := url.Values{"organization_id": {organizationID}}
	return c.do(ctx, http.MethodDelete, "/people/"+url.PathEscape(personID), q, nil, nil)
}

// AccessRequests lists pending requests for this app; organizationID "" means every organization.
func (c *Client) AccessRequests(ctx context.Context, organizationID string) ([]AccessRequest, error) {
	var out []AccessRequest
	var q url.Values
	if organizationID != "" {
		q = url.Values{"organization_id": {organizationID}}
	}
	if err := c.do(ctx, http.MethodGet, "/access-requests", q, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// ApproveAccessRequest approves a pending request with a role and returns the new subscriber.
func (c *Client) ApproveAccessRequest(ctx context.Context, requestID, role string) (*Person, error) {
	var out Person
	path := "/access-requests/" + url.PathEscape(requestID) + "/approve"
	if err := c.do(ctx, http.MethodPost, path, nil, map[string]string{"role": role}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeclineAccessRequest declines a pending request.
func (c *Client) DeclineAccessRequest(ctx context.Context, requestID string) error {
	return c.do(ctx, http.MethodPost, "/access-requests/"+url.PathEscape(requestID)+"/decline", nil, nil, nil)
}

// SetManifest tells the Hub what this app is. Run does this at start; call it directly only if
// you don't use Run.
func (c *Client) SetManifest(ctx context.Context, m Manifest) (*ManifestResult, error) {
	body := struct {
		Manifest
		ContractVersion string `json:"contract_version"`
	}{m, ContractVersion}
	var out ManifestResult
	if err := c.do(ctx, http.MethodPut, "/manifest", nil, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Heartbeat reports the app is up (or degraded). Run sends one every minute.
func (c *Client) Heartbeat(ctx context.Context, hb Heartbeat) error {
	if hb.Status == "" {
		hb.Status = StatusOK
	}
	return c.do(ctx, http.MethodPost, "/heartbeat", nil, hb, nil)
}

// ProveInstall asks the Hub for a proof that organizationID installed this app, to hand to another
// app it enrolls with. ErrNotFound when the organization didn't install it. A proof lasts 5
// minutes and works once.
func (c *Client) ProveInstall(ctx context.Context, organizationID string) (*InstallProof, error) {
	var out InstallProof
	body := map[string]string{"organization_id": organizationID}
	if err := c.do(ctx, http.MethodPost, "/install-proofs", nil, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// VerifyInstall checks a proof another app handed this one, and uses it up. ErrNotFound when it's
// unknown, expired, used, its organization has since uninstalled that app, or that organization
// didn't install this (the verifying) app — an app learns only about organizations it serves.
func (c *Client) VerifyInstall(ctx context.Context, proof string) (*VerifiedInstall, error) {
	var out VerifiedInstall
	if err := c.do(ctx, http.MethodPost, "/install-proofs/verify", nil, map[string]string{"proof": proof}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
