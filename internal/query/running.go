package query

import (
	"context"
	"errors"
	"net/http"

	"github.com/google/uuid"

	"rampart/internal/domain"
	"rampart/internal/store"
)

// maxRunning bounds an answer. A deployment of more containers is told that there are more.
const maxRunning = 500

// runningImageReader reads what runs in the cluster (D238).
type runningImageReader interface {
	ReadsRunningImages(ctx context.Context) (bool, error)
	RunningImagesOfApplication(ctx context.Context, tenantID, appID uuid.UUID, limit int) ([]domain.RunningImageView, error)
	RunningImagesOfFinding(ctx context.Context, tenantID, findingID uuid.UUID, limit int) ([]domain.RunningImageView, error)
}

// RunningImagesResponse is what runs, with the build that each image comes from.
type RunningImagesResponse struct {
	Items []domain.RunningImageView `json:"items"`
	// Configured is false when no ClusterScanSource reads the pods: an empty list then says nothing.
	Configured bool `json:"configured"`
	More       bool `json:"more,omitempty"`
}

// handleApplicationRunning handles GET /api/v1/applications/{id}/running.
func (a *API) handleApplicationRunning(w http.ResponseWriter, r *http.Request) {
	a.running(w, r, "Application not found", func(st runningImageReader, tenantID, id uuid.UUID) ([]domain.RunningImageView, error) {
		app, err := a.store.GetApplication(r.Context(), tenantID, id)
		if err != nil || app == nil {
			return nil, store.ErrNotFound
		}
		return st.RunningImagesOfApplication(r.Context(), tenantID, id, maxRunning+1)
	})
}

// handleFindingRunning handles GET /api/v1/findings/{id}/running: where the image, or what was built from the repository, of a finding runs.
func (a *API) handleFindingRunning(w http.ResponseWriter, r *http.Request) {
	a.running(w, r, "Finding not found", func(st runningImageReader, tenantID, id uuid.UUID) ([]domain.RunningImageView, error) {
		return st.RunningImagesOfFinding(r.Context(), tenantID, id, maxRunning+1)
	})
}

func (a *API) running(w http.ResponseWriter, r *http.Request, missing string, read func(st runningImageReader, tenantID, id uuid.UUID) ([]domain.RunningImageView, error)) {
	tenantID, _, ok := a.requireRole(w, r, domain.PermRead)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		problem(w, http.StatusNotFound, "not-found", missing)
		return
	}
	res := RunningImagesResponse{Items: []domain.RunningImageView{}}
	st, ok := a.store.(runningImageReader)
	if !ok {
		writeJSON(w, http.StatusOK, res)
		return
	}
	if res.Items, err = read(st, tenantID, id); errors.Is(err, store.ErrNotFound) {
		problem(w, http.StatusNotFound, "not-found", missing)
		return
	}
	if err == nil {
		res.Configured, err = st.ReadsRunningImages(r.Context())
	}
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Could not read what runs in the cluster")
		return
	}
	if len(res.Items) > maxRunning {
		res.Items, res.More = res.Items[:maxRunning], true
	}
	writeJSON(w, http.StatusOK, res)
}
