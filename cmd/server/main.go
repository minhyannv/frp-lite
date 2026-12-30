package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"frp-lite/internal/config"
	"frp-lite/internal/tunnel"
)

func main() {
	configPath := flag.String("config", "server.json", "path to server configuration file")
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	cfg, err := config.LoadServer(*configPath)
	if err != nil {
		logger.Error("load server config failed", "path", *configPath, "err", err)
		os.Exit(1)
	}
	srv, err := tunnel.NewServer(cfg, logger)
	if err != nil {
		logger.Error("create server failed", "err", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := srv.Start(ctx); err != nil {
		logger.Error("start server failed", "err", err)
		os.Exit(1)
	}
	logger.Info("server started", "config", *configPath)

	<-ctx.Done()
	logger.Info("shutting down server")
	if err := srv.Close(); err != nil {
		logger.Error("close server failed", "err", err)
	}
}
