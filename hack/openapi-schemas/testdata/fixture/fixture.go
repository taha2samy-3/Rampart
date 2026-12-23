// Package fixture is a small server the generator's tests read. Nothing imports it.
package fixture

import (
	"encoding/json"
	"net/http"
	"time"

	"rampart/internal/httpjson"
)

type base struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Item has the field shapes the API uses.
type Item struct {
	base
	Name     int               `json:"name"` // hides the embedded one
	Due      *time.Time        `json:"due"`
	Note     *string           `json:"note,omitempty"`
	Tags     []string          `json:"tags"`
	Labels   map[string]string `json:"labels,omitempty"`
	Count    int64             `json:"count,string"`
	Secret   string            `json:"-"`
	Sent     time.Time         `json:"sent,omitempty"` // omitempty never leaves out a struct
	Left     time.Time         `json:"left,omitzero"`
	Children []Item            `json:"children"`
	Raw      json.RawMessage   `json:"raw"`
	hidden   string
}

type later struct {
	Level string `json:"level"`
	base2
}

type base2 struct {
	Level int `json:"level"`
}

type server struct{}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.WriteHeader(status)
	_ = httpjson.Encode(w, v)
}

func wrap(h http.HandlerFunc) http.HandlerFunc { return h }

func (s *server) routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/items/{id}", s.handleItem)
	mux.HandleFunc("GET /api/v1/items", wrap(s.handleList))
	mux.HandleFunc("PUT /api/v1/items/{id}", s.handlePut)
	mux.HandleFunc("GET /api/v1/later", s.handleLater)
	mux.HandleFunc("GET /api/v1/a", s.handleA)
	mux.HandleFunc("GET /api/v1/b", s.handleB)
	mux.HandleFunc("POST /api/v1/items", s.handleCreate)
	mux.HandleFunc("GET /api/v1/nothing", s.handleNothing)
	mux.HandleFunc("GET /api/v1/by-hand", s.byHand)
	mux.HandleFunc("GET /healthz", s.handleNothing)
}

func (s *server) handleItem(w http.ResponseWriter, r *http.Request) {
	if r.PathValue("id") == "" {
		writeJSON(w, http.StatusBadRequest, base{})
		return
	}
	s.send(w, Item{hidden: "x"})
}

func (s *server) send(w http.ResponseWriter, it Item) {
	w.WriteHeader(http.StatusOK)
	_ = httpjson.Encode(w, it)
}

func (s *server) handleList(w http.ResponseWriter, r *http.Request) {
	res := map[string]any{"items": []Item{}, "total": 3}
	if r.URL.Query().Has("cursor") {
		res["next_cursor"] = "x"
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *server) handlePut(w http.ResponseWriter, r *http.Request) {
	status := http.StatusOK
	if r.ContentLength == 0 {
		status = http.StatusCreated
	}
	writeJSON(w, status, base{})
}

func (s *server) handleCreate(w http.ResponseWriter, r *http.Request) {
	respond := func(it Item, status int) {
		w.WriteHeader(status)
		_ = httpjson.Encode(w, it)
	}
	if r.Header.Get("Idempotency-Key") != "" {
		respond(Item{}, http.StatusOK)
		return
	}
	respond(Item{}, http.StatusCreated)
}

func (s *server) handleLater(w http.ResponseWriter, _ *http.Request) { writeJSON(w, 200, later{}) }

func (s *server) handleA(w http.ResponseWriter, _ *http.Request) {
	type point struct {
		Day string `json:"day"`
	}
	writeJSON(w, 200, []point{})
}

func (s *server) handleB(w http.ResponseWriter, _ *http.Request) {
	type point struct {
		Value int `json:"value"`
	}
	writeJSON(w, 200, []point{})
}

func (s *server) handleNothing(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusNoContent)
}

// byHand encodes by itself, so nothing keeps a nil list in it from being null.
func (s *server) byHand(w http.ResponseWriter, _ *http.Request) {
	_ = json.NewEncoder(w).Encode(base{})
}
