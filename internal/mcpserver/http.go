package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"rampart/internal/auth"
)

const maxAnswer = 16 << 20

// Handler serves the protocol over HTTP at /mcp. Every request stands alone, so any replica can answer it.
type Handler struct {
	// REST is the API with its audit log, called within this process.
	REST    http.Handler
	Grants  auth.AssistantStore
	OAuth   *auth.OAuth
	Version string
	// Allow counts the request against the limit of the person, and answers when it is one too many. user is nil before anybody is known.
	Allow  func(w http.ResponseWriter, r *http.Request, user *auth.ContextUser) bool
	Logger *slog.Logger
	Now    func() time.Time
}

type connection struct {
	grant *auth.AssistantPrincipal
	user  *auth.ContextUser
	from  *http.Request
}

type connectionKey struct{}

// Routes mounts it.
func (h *Handler) Routes(mux *http.ServeMux) {
	inner := mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
		c, ok := r.Context().Value(connectionKey{}).(*connection)
		if !ok {
			return nil
		}
		return New(&inProcess{h.REST, c}, Options{Version: h.Version, Web: strings.TrimSuffix(h.OAuth.ResourceURL(), "/mcp"), MayWrite: c.grant.MayWrite})
	}, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true, Logger: h.Logger, MaxRequestBodyBytes: 1 << 20, PropagateRequestCancellation: true})
	now := h.Now
	if now == nil {
		now = time.Now
	}
	// A page of another site cannot use it, even where a proxy adds the token.
	mux.Handle("/mcp", http.NewCrossOriginProtection().Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		grant, user, err := auth.AuthenticateAssistant(r, h.Grants, now().UTC())
		if err != nil {
			if h.Allow == nil || h.Allow(w, r, nil) {
				h.OAuth.Challenge(w, r.Header.Get("Authorization") != "")
			}
			return
		}
		if h.Allow != nil && !h.Allow(w, r, user) {
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		inner.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), connectionKey{}, &connection{grant, user, r})))
	})))
}

// inProcess calls the API of this server as the person. The token of the assistant goes no further than the endpoint it is for.
type inProcess struct {
	rest http.Handler
	c    *connection
}

func (p *inProcess) Call(ctx context.Context, method, path string, query url.Values, body any) (int, []byte, error) {
	var in io.Reader = http.NoBody
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		in = bytes.NewReader(b)
	}
	r, err := http.NewRequestWithContext(auth.ContextWithUser(ctx, p.c.user), method, path+encoded(query), in)
	if err != nil {
		return 0, nil, err
	}
	r.RemoteAddr = p.c.from.RemoteAddr
	for _, v := range p.c.from.Header.Values("X-Forwarded-For") {
		r.Header.Add("X-Forwarded-For", v)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("User-Agent", "Assistant: "+p.c.grant.ClientName) // the audit log keeps it, so a change by an assistant is told from one by hand
	w := httptest.NewRecorder()
	p.rest.ServeHTTP(w, r)
	return w.Code, w.Body.Bytes(), nil
}

func encoded(q url.Values) string {
	if len(q) == 0 {
		return ""
	}
	return "?" + q.Encode()
}

// Remote calls the API of a server with a token: `rampart mcp`, on the machine of the person.
type Remote struct {
	Server, Token string
	Client        *http.Client
}

// Call implements API.
func (c *Remote) Call(ctx context.Context, method, path string, query url.Values, body any) (int, []byte, error) {
	var in io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		in = bytes.NewReader(b)
	}
	r, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.Server, "/")+path+encoded(query), in)
	if err != nil {
		return 0, nil, err
	}
	r.Header.Set("Authorization", "Bearer "+c.Token)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("User-Agent", "Assistant: rampart mcp")
	res, err := c.Client.Do(r)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(res.Body, maxAnswer))
	return res.StatusCode, b, err
}
