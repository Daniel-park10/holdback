// Command holdback runs the package firewall.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Daniel-park10/holdback/internal/config"
	"github.com/Daniel-park10/holdback/internal/gate"
	"github.com/Daniel-park10/holdback/internal/npm"
	"github.com/Daniel-park10/holdback/internal/osv"
	"github.com/Daniel-park10/holdback/internal/pypi"
	"github.com/Daniel-park10/holdback/internal/server"
	"github.com/Daniel-park10/holdback/internal/store"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version":
			fmt.Println(version)
			return
		case "healthcheck":
			// Used by the container HEALTHCHECK; the image has no shell or curl.
			os.Exit(healthcheck())
		default:
			fmt.Fprintf(os.Stderr, "usage: holdback [version|healthcheck]\nConfiguration is read from HOLDBACK_* environment variables.\n")
			os.Exit(2)
		}
	}
	if err := run(); err != nil {
		slog.Error("holdback stopped", "err", err)
		os.Exit(1)
	}
}

func healthcheck() int {
	addr := os.Getenv("HOLDBACK_ADDR")
	if addr == "" {
		addr = ":8080"
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return 1
	}
	client := &http.Client{Timeout: 3 * time.Second}
	res, err := client.Get("http://127.0.0.1:" + port + "/readyz")
	if err != nil {
		return 1
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	var level slog.Level
	_ = level.UnmarshalText([]byte(cfg.LogLevel))
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level}))
	slog.SetDefault(log)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st, err := store.Open(ctx, cfg.DBPath)
	if err != nil {
		return err
	}
	defer st.Close()

	osvClient := osv.New(nil)
	osvClient.BaseURL = cfg.OSVURL
	g := &gate.Gate{Policies: st, OSV: osvClient, Exemptions: st, Recorder: st, Log: log}

	npmProxy := npm.New(g, cfg.PublicURL)
	npmProxy.Upstream = cfg.NPMUpstream
	npmProxy.Log = log
	pypiProxy := pypi.New(g, cfg.PublicURL)
	pypiProxy.Index = cfg.PyPIIndex
	pypiProxy.Files = cfg.PyPIFiles
	pypiProxy.Log = log

	srv := &server.Server{Store: st, NPM: npmProxy, PyPI: pypiProxy, AdminToken: cfg.AdminToken, Log: log, Version: version}
	httpServer := &http.Server{
		Addr:              cfg.Addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	if cfg.AdminToken == "" {
		log.Warn("HOLDBACK_ADMIN_TOKEN is not set: the admin API and dashboard data are disabled")
	}
	errc := make(chan error, 1)
	go func() {
		log.Info("holdback listening", "addr", cfg.Addr, "version", version)
		errc <- httpServer.ListenAndServe()
	}()
	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
		log.Info("shutting down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		return httpServer.Shutdown(shutdownCtx)
	}
	return nil
}
