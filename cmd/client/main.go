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
	configPath := flag.String("config", "client.json", "path to client configuration file")
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	cfg, err := config.LoadClient(*configPath)
	if err != nil {
		logger.Error("load client config failed", "path", *configPath, "err", err)
		os.Exit(1)
	}
	client, err := tunnel.NewClient(cfg, logger)
	if err != nil {
		logger.Error("create client failed", "err", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	logger.Info("client starting", "server", cfg.Server, "pool_size", cfg.PoolSize)
	if err := client.Run(ctx); err != nil {
		logger.Error("client stopped with error", "err", err)
		os.Exit(1)
	}
	logger.Info("client stopped")
}
