package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"snapbeam/server/internal/api"
	"snapbeam/server/internal/hub"
	"snapbeam/server/internal/store"
)

func main() {
	addr := envOrDefault("SNAPBEAM_ADDR", ":8787")
	dataDir := envOrDefault("SNAPBEAM_DATA_DIR", "./data")
	bootstrapToken := os.Getenv("SNAPBEAM_BOOTSTRAP_TOKEN")

	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		log.Fatalf("create data dir: %v", err)
	}

	dbPath := filepath.Join(dataDir, "snapbeam.db")
	st, err := store.Open(dbPath)
	if err != nil {
		log.Fatalf("open store: %v", err)
	}
	defer func() {
		if err := st.Close(); err != nil {
			log.Printf("close store: %v", err)
		}
	}()

	wsHub := hub.NewHub()
	apiServer, err := api.NewServer(st, wsHub, api.Config{
		DataDir:        dataDir,
		BootstrapToken: bootstrapToken,
	})
	if err != nil {
		log.Fatalf("init api server: %v", err)
	}

	httpServer := &http.Server{
		Addr:              addr,
		Handler:           apiServer,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(60 * time.Second)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if removed, err := apiServer.RunGC(); err != nil {
					log.Printf("gc error: %v", err)
				} else if removed > 0 {
					log.Printf("gc removed %d expired blob files", removed)
				}
			}
		}
	}()

	serverErr := make(chan error, 1)
	go func() {
		log.Printf("snapbeam-server listening on %s (data_dir=%s)", addr, dataDir)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serverErr <- err
		}
		close(serverErr)
	}()

	select {
	case err := <-serverErr:
		if err != nil {
			log.Printf("http server error: %v", err)
		}
		stop()
	case <-ctx.Done():
		log.Printf("shutting down snapbeam-server...")
	}

	wsHub.CloseAll()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		log.Printf("http shutdown error: %v", err)
	}

	wg.Wait()
	log.Printf("snapbeam-server stopped")
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
