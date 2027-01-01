package auth

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"rampart/internal/domain"
)

var (
	ErrAuthorizationPending = errors.New("authorization_pending")
	ErrExpiredToken         = errors.New("expired_token")
	ErrAccessDenied         = errors.New("access_denied")
	ErrInvalidGrant         = errors.New("invalid_grant")
	ErrTooManyRequests      = errors.New("too_many_requests")
)

// maxPendingDeviceCodes bounds the memory that sign-in requests take. When it is reached the oldest request nobody approved gives way to
// the new one: refusing the new one would let whoever asks for a thousand codes stop every rampart login for 15 minutes (D271).
// Note: DeviceAuthManager is single-replica in-memory state; multi-replica device flow requires shared DB backing.
const maxPendingDeviceCodes = 1000

// DeviceRequest tracks an RFC 8628 device authorization request.
type DeviceRequest struct {
	DeviceCode string
	UserCode   string
	ClientID   string
	Scope      string
	ExpiresAt  time.Time
	Interval   int

	Approved bool
	Denied   bool
	Token    string
}

// DeviceCodeResponse is returned by POST /auth/device/code.
type DeviceCodeResponse struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

// DeviceTokenResponse is returned by POST /auth/device/token when approved.
type DeviceTokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
}

// DeviceAuthManager manages pending RFC 8628 device authorization requests (Phase 2, D8, D54).
type DeviceAuthManager struct {
	mu         sync.RWMutex
	byDevice   map[string]*DeviceRequest
	byUser     map[string]*DeviceRequest
	tokenStore TokenStore
}

func NewDeviceAuthManager(tokenStore TokenStore) *DeviceAuthManager {
	return &DeviceAuthManager{
		byDevice:   make(map[string]*DeviceRequest),
		byUser:     make(map[string]*DeviceRequest),
		tokenStore: tokenStore,
	}
}

// allScopes is every scope a token may carry (docs/14 section 8). Scopes are not yet enforced anywhere in the
// API (only the role is, D62); this list keeps the issued token's declared scopes honest with what the CLI
// asked for, rather than silently ignoring the request and always minting every scope.
var allScopes = []string{"ingest", "read", "triage", "admin"}

// requestedScopes parses an OAuth scope string (space-separated, RFC 6749 section 3.3) against allScopes. An
// empty or entirely unrecognized request falls back to every scope, which is what every caller got before this
// existed, so an older CLI that sends no scope keeps working.
func requestedScopes(raw string) []string {
	var out []string
	for _, s := range strings.Fields(raw) {
		if contains(allScopes, s) {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return append([]string(nil), allScopes...)
	}
	return out
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

const userCodeAlphabet = "BCDFGHJKLMNPQRSTVWXZ23456789"

func generateUserCode() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	chars := make([]byte, 8)
	for i := range b {
		chars[i] = userCodeAlphabet[int(b[i])%len(userCodeAlphabet)]
	}
	return fmt.Sprintf("%s-%s", string(chars[:4]), string(chars[4:]))
}

func normalizeUserCode(s string) string {
	s = strings.ToUpper(strings.TrimSpace(s))
	s = strings.ReplaceAll(s, "-", "")
	s = strings.ReplaceAll(s, " ", "")
	if len(s) == 8 {
		return fmt.Sprintf("%s-%s", s[:4], s[4:])
	}
	return s
}

func (m *DeviceAuthManager) pruneLocked(now time.Time) {
	for code, req := range m.byDevice {
		if now.After(req.ExpiresAt) {
			delete(m.byDevice, code)
			if m.byUser[req.UserCode] == req {
				delete(m.byUser, req.UserCode)
			}
		}
	}
}

// evictLocked removes the oldest request that nobody approved, and reports whether there was one. An approved request waits for its CLI to
// fetch the token, so it stays.
func (m *DeviceAuthManager) evictLocked() bool {
	var oldest *DeviceRequest
	for _, req := range m.byDevice {
		if !req.Approved && (oldest == nil || req.ExpiresAt.Before(oldest.ExpiresAt)) {
			oldest = req
		}
	}
	if oldest == nil {
		return false
	}
	delete(m.byDevice, oldest.DeviceCode)
	if m.byUser[oldest.UserCode] == oldest {
		delete(m.byUser, oldest.UserCode)
	}
	return true
}

// LookupPending returns a safe copy (no device_code or token) of a pending device request for display on the consent page.
func (m *DeviceAuthManager) LookupPending(rawUserCode string) (DeviceRequest, bool) {
	norm := normalizeUserCode(rawUserCode)
	now := time.Now().UTC()

	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneLocked(now)

	req, ok := m.byUser[norm]
	if !ok {
		return DeviceRequest{}, false
	}
	return DeviceRequest{
		UserCode:  req.UserCode,
		ClientID:  req.ClientID,
		Scope:     req.Scope,
		ExpiresAt: req.ExpiresAt,
		Interval:  req.Interval,
		Approved:  req.Approved,
		Denied:    req.Denied,
	}, true
}

// CreateDeviceCode initiates the device flow and generates device_code and user_code.
func (m *DeviceAuthManager) CreateDeviceCode(clientID, scope, baseURL string) (*DeviceCodeResponse, error) {
	now := time.Now().UTC()
	devBytes := make([]byte, 24)
	if _, err := rand.Read(devBytes); err != nil {
		return nil, fmt.Errorf("failed to generate device code: %w", err)
	}
	deviceCode := hex.EncodeToString(devBytes)

	m.mu.Lock()
	m.pruneLocked(time.Now().UTC())
	if len(m.byDevice) >= maxPendingDeviceCodes && !m.evictLocked() {
		m.mu.Unlock()
		return nil, ErrTooManyRequests
	}
	var userCode string
	for range 16 {
		cand := generateUserCode()
		if _, exists := m.byUser[cand]; !exists {
			userCode = cand
			break
		}
	}
	if userCode == "" {
		m.mu.Unlock()
		return nil, ErrTooManyRequests
	}
	req := &DeviceRequest{
		DeviceCode: deviceCode,
		UserCode:   userCode,
		ClientID:   clientID,
		Scope:      scope,
		ExpiresAt:  now.Add(15 * time.Minute),
		Interval:   5,
	}
	m.byDevice[deviceCode] = req
	m.byUser[userCode] = req
	m.mu.Unlock()

	baseURL = strings.TrimRight(baseURL, "/")
	verifyURI := baseURL + "/auth/device"
	verifyURIComplete := fmt.Sprintf("%s?user_code=%s", verifyURI, userCode)

	return &DeviceCodeResponse{
		DeviceCode:              deviceCode,
		UserCode:                userCode,
		VerificationURI:         verifyURI,
		VerificationURIComplete: verifyURIComplete,
		ExpiresIn:               900,
		Interval:                req.Interval,
	}, nil
}

// VerifyUserCode approves a pending user code on behalf of an authenticated user.
func (m *DeviceAuthManager) VerifyUserCode(ctx context.Context, rawUserCode string, user *ContextUser) error {
	norm := normalizeUserCode(rawUserCode)

	m.mu.Lock()
	defer m.mu.Unlock()

	req, ok := m.byUser[norm]
	if !ok {
		return ErrInvalidGrant
	}
	if time.Now().UTC().After(req.ExpiresAt) {
		delete(m.byDevice, req.DeviceCode)
		delete(m.byUser, norm)
		return ErrExpiredToken
	}
	if req.Denied {
		return ErrAccessDenied
	}
	if req.Approved {
		return ErrInvalidGrant
	}

	if user == nil || user.TenantID == domain.NilID {
		return errors.New("user has no active tenant")
	}

	subject := user.Email
	if subject == "" {
		subject = user.Subject
	}

	scopes := requestedScopes(req.Scope)
	duration := 30 * 24 * time.Hour // 30 days
	rawToken, record, err := GenerateToken(user.TenantID, user.Role, subject, scopes, duration)
	if err != nil {
		return fmt.Errorf("failed to generate token: %w", err)
	}

	record.UserID = user.Person()
	if m.tokenStore != nil {
		if err := m.tokenStore.SaveToken(ctx, record); err != nil {
			return fmt.Errorf("failed to save token: %w", err)
		}
	}

	req.Approved = true
	req.Token = rawToken
	return nil
}

// DenyUserCode marks the request denied.
func (m *DeviceAuthManager) DenyUserCode(rawUserCode string) error {
	norm := normalizeUserCode(rawUserCode)
	now := time.Now().UTC()

	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneLocked(now)

	req, ok := m.byUser[norm]
	if !ok {
		return ErrInvalidGrant
	}
	if now.After(req.ExpiresAt) {
		delete(m.byDevice, req.DeviceCode)
		delete(m.byUser, norm)
		return ErrExpiredToken
	}
	if req.Approved {
		return ErrInvalidGrant
	}
	req.Denied = true
	return nil
}

// PollToken checks if the device code has been approved.
func (m *DeviceAuthManager) PollToken(deviceCode, clientID string) (*DeviceTokenResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	req, ok := m.byDevice[deviceCode]
	if !ok {
		return nil, ErrInvalidGrant
	}
	if time.Now().UTC().After(req.ExpiresAt) {
		delete(m.byDevice, deviceCode)
		delete(m.byUser, req.UserCode)
		return nil, ErrExpiredToken
	}
	if req.Denied {
		delete(m.byDevice, deviceCode)
		delete(m.byUser, req.UserCode)
		return nil, ErrAccessDenied
	}
	if !req.Approved {
		return nil, ErrAuthorizationPending
	}

	// Approved! Consume the request and return token
	token := req.Token
	delete(m.byDevice, deviceCode)
	delete(m.byUser, req.UserCode)

	return &DeviceTokenResponse{
		AccessToken: token,
		TokenType:   "Bearer",
		ExpiresIn:   30 * 86400,
	}, nil
}
