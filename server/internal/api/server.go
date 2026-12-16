package api

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/gorilla/websocket"

	"snapbeam/server/internal/crypto"
	"snapbeam/server/internal/hub"
	"snapbeam/server/internal/store"
)

// Config holds configuration options for the SnapBeam HTTP/WebSocket API server.
type Config struct {
	DataDir        string
	BootstrapToken string
	NowFunc        func() int64
}

// Server exposes the SnapBeam v1 HTTP and WebSocket API.
type Server struct {
	store          *store.Store
	hub            *hub.Hub
	blobsDir       string
	bootstrapToken string
	nowFn          func() int64
	upgrader       websocket.Upgrader
	mux            *http.ServeMux
}

type apiError struct {
	Status  int
	Code    string
	Message string
}

// NewServer initializes the API Server, ensures blob storage exists, and wires all 14 protocol endpoints.
func NewServer(st *store.Store, h *hub.Hub, cfg Config) (*Server, error) {
	blobsDir := filepath.Join(cfg.DataDir, "blobs")
	if err := os.MkdirAll(blobsDir, 0o755); err != nil {
		return nil, err
	}
	nowFn := cfg.NowFunc
	if nowFn == nil {
		nowFn = func() int64 { return time.Now().UnixMilli() }
	}

	s := &Server{
		store:          st,
		hub:            h,
		blobsDir:       blobsDir,
		bootstrapToken: cfg.BootstrapToken,
		nowFn:          nowFn,
		upgrader: websocket.Upgrader{
			ReadBufferSize:  4096,
			WriteBufferSize: 4096,
			CheckOrigin:     func(r *http.Request) bool { return true },
		},
		mux: http.NewServeMux(),
	}
	s.registerRoutes()
	return s, nil
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

// RunGC deletes expired database rows and unreferenced expired blob files from disk.
func (s *Server) RunGC() (int, error) {
	paths, err := s.store.PurgeExpired(s.nowMillis())
	if err != nil {
		return 0, err
	}
	removed := 0
	for _, p := range paths {
		if p == "" {
			continue
		}
		if err := os.Remove(p); err == nil {
			removed++
		}
	}
	return removed, nil
}

func (s *Server) nowMillis() int64 {
	return s.nowFn()
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.HandleFunc("POST /v1/vaults/bootstrap", s.handleBootstrap)
	s.mux.HandleFunc("POST /v1/vaults/{vault_id}/pairings", s.handleCreatePairing)
	s.mux.HandleFunc("POST /v1/devices/register", s.handleRegisterDevice)
	s.mux.HandleFunc("GET /v1/devices/me/status", s.handleDeviceMeStatus)
	s.mux.HandleFunc("GET /v1/devices", s.handleListDevices)
	s.mux.HandleFunc("POST /v1/devices/{device_id}/approve", s.handleApproveDevice)
	s.mux.HandleFunc("POST /v1/devices/{device_id}/revoke", s.handleRevokeDevice)
	s.mux.HandleFunc("GET /v1/keys/wraps", s.handleGetKeyWraps)
	s.mux.HandleFunc("PUT /v1/blobs/{blob_id}", s.handlePutBlob)
	s.mux.HandleFunc("GET /v1/blobs/{blob_id}", s.handleGetBlob)
	s.mux.HandleFunc("POST /v1/items", s.handleCreateItem)
	s.mux.HandleFunc("GET /v1/events", s.handleListEvents)
	s.mux.HandleFunc("DELETE /v1/items/{item_id}", s.handleDeleteItem)
	s.mux.HandleFunc("GET /v1/ws", s.handleWebSocket)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, crypto.ErrorResponse{
		Error: crypto.ErrorDetail{
			Code:    code,
			Message: message,
		},
	})
}

func writeAPIError(w http.ResponseWriter, err *apiError) {
	writeError(w, err.Status, err.Code, err.Message)
}

func isSafeID(id string) bool {
	if len(id) == 0 || len(id) > 128 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}
