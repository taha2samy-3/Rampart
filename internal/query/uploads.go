package query

import (
	"net/http"

	"rampart/internal/domain"
	"rampart/internal/ingest"
)

// SetGateway attaches the ingest gateway, which serves the uploads of the UI and the API.
func (a *API) SetGateway(gw *ingest.Gateway) {
	a.gw = gw
}

// The upload routes of the query API are the gateway's (docs/13 section 1): one code path resolves the asset, checks
// the digest and starts the run, whichever address a report came to. A process without the gateway cannot take a
// report and says so. It used to record a completed run for a file nobody had parsed (D209).

func (a *API) handleCreateUpload(w http.ResponseWriter, r *http.Request) {
	if a.gw == nil {
		a.noGateway(w, r)
		return
	}
	a.gw.HandleCreateUpload(w, r)
}

func (a *API) handleCompleteUpload(w http.ResponseWriter, r *http.Request) {
	if a.gw == nil {
		a.noGateway(w, r)
		return
	}
	a.gw.HandleCompleteUpload(w, r)
}

func (a *API) handleDirectUpload(w http.ResponseWriter, r *http.Request) {
	if a.gw == nil {
		a.noGateway(w, r)
		return
	}
	a.gw.HandleUploadReport(w, r)
}

// noGateway checks who asks first, as the gateway does: what this server runs is not told to a stranger.
func (a *API) noGateway(w http.ResponseWriter, r *http.Request) {
	if _, _, _, ok := a.requireAny(w, r, domain.PermUpload); !ok {
		return
	}
	problem(w, http.StatusServiceUnavailable, "unavailable", "This server does not take reports: the ingest gateway is not running in it")
}
