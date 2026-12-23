package query

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/provenance"
	"rampart/internal/store"
)

// ProvenanceVerifier verifies SLSA provenance against the roots of trust the server was given (G3, D194).
type ProvenanceVerifier interface {
	Verify(bundleJSON []byte, digest string, exp provenance.Expectations) (*provenance.Result, error)
	Issuers() []string
}

// SetProvenanceVerifier gives the server its roots of trust. Without them provenance cannot be verified, and an
// upload says so (503) rather than storing what nobody checked.
func (a *API) SetProvenanceVerifier(v ProvenanceVerifier) { a.provenance = v }

type buildProvenanceStore interface {
	SaveBuildProvenance(ctx context.Context, tenantID uuid.UUID, p store.BuildProvenance, bundle string) (store.BuildProvenance, bool, error)
	ListBuildProvenance(ctx context.Context, tenantID, appID uuid.UUID, limit int) ([]store.BuildProvenance, error)
	GetBuildProvenanceBundle(ctx context.Context, tenantID, appID, id uuid.UUID) (string, error)
}

// ProvenanceRequest is what CI sends: the Sigstore bundle, as "gh attestation download" writes it or as the attest
// action outputs it, and the digest of the artifact it is for.
type ProvenanceRequest struct {
	Bundle         json.RawMessage `json:"bundle"`
	ArtifactDigest string          `json:"artifact_digest"`
}

// ProvenanceList is an application's verified provenance, and whether this server can verify more.
type ProvenanceList struct {
	Items      []store.BuildProvenance `json:"items"`
	Configured bool                    `json:"configured"`
	Issuers    []string                `json:"issuers"`
}

func (a *API) provenanceApp(w http.ResponseWriter, r *http.Request, min auth.Role) (uuid.UUID, *auth.ContextUser, buildProvenanceStore, provenance.Expectations, uuid.UUID, bool) {
	var none provenance.Expectations
	tenantID, user, scope, ok := a.requireAny(w, r, min)
	if !ok {
		return uuid.Nil, nil, nil, none, uuid.Nil, false
	}
	appID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		problem(w, http.StatusNotFound, "not-found", "Application not found")
		return uuid.Nil, nil, nil, none, uuid.Nil, false
	}
	if !scope.allows(appID, min) {
		problem(w, http.StatusForbidden, "forbidden", "Your role does not allow this on this application: it needs "+string(min))
		return uuid.Nil, nil, nil, none, uuid.Nil, false
	}
	app, err := a.store.GetApplication(r.Context(), tenantID, appID)
	if err != nil || app == nil {
		problem(w, http.StatusNotFound, "not-found", "Application not found")
		return uuid.Nil, nil, nil, none, uuid.Nil, false
	}
	ps, ok := a.store.(buildProvenanceStore)
	if !ok {
		problem(w, http.StatusNotImplemented, "unsupported", "Build provenance needs PostgreSQL")
		return uuid.Nil, nil, nil, none, uuid.Nil, false
	}
	exp := provenance.Expectations{SignerWorkflows: app.ProvenanceSigners}
	if app.Type == "repo" {
		exp.Repository = app.Repository // an application that names its repository expects its builds from it
	}
	return tenantID, user, ps, exp, app.ID, true
}

// handlePutProvenance is PUT /api/v1/applications/{id}/provenance: CI sends the SLSA provenance of an artifact it
// built. Rampart verifies it as SLSA asks a consumer to, and keeps it only if it verifies, with the level the roots of
// trust give it. The same bundle sent again is the same record (200, not 201).
func (a *API) handlePutProvenance(w http.ResponseWriter, r *http.Request) {
	tenantID, user, ps, exp, appID, ok := a.provenanceApp(w, r, auth.RoleMaintainer)
	if !ok {
		return
	}
	if a.provenance == nil {
		problem(w, http.StatusServiceUnavailable, "unavailable", "Build provenance is not configured on this server: it has no trusted roots (provenance.trustedRoots), so nothing can be verified")
		return
	}
	var req ProvenanceRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, provenance.MaxBundleBytes+(16<<10)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			problem(w, http.StatusRequestEntityTooLarge, "too-large", "A provenance bundle must be under 256 KiB")
			return
		}
		problem(w, http.StatusBadRequest, "validation", "The body is not a provenance upload: "+err.Error())
		return
	}
	raw := bytes.TrimSpace(req.Bundle)
	if len(raw) > 0 && raw[0] == '"' { // a bundle sent as a JSON string, as some CI steps hold it
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			problem(w, http.StatusBadRequest, "validation", `"bundle" is not a Sigstore bundle`)
			return
		}
		raw = bytes.TrimSpace([]byte(s))
	}
	if len(raw) == 0 || raw[0] != '{' {
		problem(w, http.StatusBadRequest, "validation", `The body needs "bundle": the Sigstore bundle, and "artifact_digest": "sha256:<hex>" of the artifact`)
		return
	}
	if strings.TrimSpace(req.ArtifactDigest) == "" {
		problem(w, http.StatusBadRequest, "validation", `The body needs "artifact_digest": "sha256:<hex>" of the artifact the provenance is for`)
		return
	}
	res, err := a.provenance.Verify(raw, req.ArtifactDigest, exp)
	if err != nil {
		if errors.Is(err, provenance.ErrRefused) {
			problem(w, http.StatusUnprocessableEntity, "provenance-refused", err.Error())
			return
		}
		// The application's own configuration cannot be read: the resource must be fixed, not the provenance.
		problem(w, http.StatusConflict, "configuration", "The application's provenance settings cannot be used: "+err.Error())
		return
	}
	sum := sha256.Sum256(raw)
	rec := store.BuildProvenance{
		ApplicationID: appID, BundleSHA256: hex.EncodeToString(sum[:]), ArtifactDigest: res.ArtifactDigest, ArtifactName: res.ArtifactName,
		Level: res.Level, LevelReason: res.LevelReason, BuildType: res.BuildType, Builder: res.Builder, BuildConfig: res.BuildConfig,
		SourceRepository: res.SourceRepository, SourceDigest: res.SourceDigest, SourceRef: res.SourceRef,
		RunnerEnvironment: res.RunnerEnvironment, Invocation: res.Invocation, IssuerOrg: res.IssuerOrg, SignedAt: res.SignedAt,
		SubmittedBy: actorOf(user),
	}
	saved, created, err := ps.SaveBuildProvenance(r.Context(), tenantID, rec, string(raw))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) { // removed while the request ran
			problem(w, http.StatusNotFound, "not-found", "Application not found")
			return
		}
		problem(w, http.StatusInternalServerError, "internal", "The provenance verified, but storing it failed")
		return
	}
	code := http.StatusOK
	if created {
		code = http.StatusCreated
	}
	writeJSON(w, code, saved)
}

// handleListProvenance is GET /api/v1/applications/{id}/provenance?limit=: the verified provenance, newest first.
func (a *API) handleListProvenance(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ps, _, appID, ok := a.provenanceApp(w, r, auth.RoleViewer)
	if !ok {
		return
	}
	limit := 50
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 200 {
			problem(w, http.StatusBadRequest, "validation", "limit is a number from 1 to 200")
			return
		}
		limit = n
	}
	items, err := ps.ListBuildProvenance(r.Context(), tenantID, appID, limit)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Failed to read the provenance")
		return
	}
	out := ProvenanceList{Items: items, Issuers: []string{}}
	if a.provenance != nil {
		out.Configured, out.Issuers = true, a.provenance.Issuers()
	}
	writeJSON(w, http.StatusOK, out)
}

// handleGetProvenanceBundle is GET /api/v1/applications/{id}/provenance/{pid}/bundle: the bundle as it was verified,
// so an auditor can verify it again with "gh attestation verify --bundle".
func (a *API) handleGetProvenanceBundle(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ps, _, appID, ok := a.provenanceApp(w, r, auth.RoleViewer)
	if !ok {
		return
	}
	pid, err := uuid.Parse(r.PathValue("pid"))
	if err != nil {
		problem(w, http.StatusNotFound, "not-found", "Provenance not found")
		return
	}
	b, err := ps.GetBuildProvenanceBundle(r.Context(), tenantID, appID, pid)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			problem(w, http.StatusNotFound, "not-found", "Provenance not found")
			return
		}
		problem(w, http.StatusInternalServerError, "internal", "Failed to read the bundle")
		return
	}
	w.Header().Set("Content-Type", "application/json") // the bundle says its own version in mediaType
	w.Header().Set("Content-Disposition", `attachment; filename="`+pid.String()+`.sigstore.json"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write([]byte(b))
}
