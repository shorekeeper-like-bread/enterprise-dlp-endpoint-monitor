// dlp-server là máy chủ quản lý trung tâm. Cấu hình qua biến môi trường, xem HANDOFF.md.
package main

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"congty.vn/dlp/server/internal/admin"
	"congty.vn/dlp/server/internal/app"
	"congty.vn/dlp/server/internal/backup"
	"congty.vn/dlp/server/internal/keys"
	"congty.vn/dlp/server/internal/store"
	"congty.vn/dlp/server/internal/worm"
)

func main() {
	if err := run(); err != nil {
		slog.Error("dlp-server dừng", "err", err)
		os.Exit(1)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	for _, name := range []string{"DLP_DATABASE_URL", "DLP_KEY_DIR", "DLP_KEY_PASSPHRASE", "DLP_PUBLIC_URL", "DLP_OIDC_ISSUER", "DLP_OIDC_CLIENT_ID"} {
		if os.Getenv(name) == "" {
			return errors.New("thiếu biến môi trường " + name)
		}
	}
	set, err := keys.Load(os.Getenv("DLP_KEY_DIR"), []byte(os.Getenv("DLP_KEY_PASSPHRASE")))
	if err != nil {
		return err
	}
	pool, err := store.OpenWhenReady(ctx, os.Getenv("DLP_DATABASE_URL"))
	if err != nil {
		return err
	}
	defer pool.Close()
	agents, err := net.Listen("tcp", cmp.Or(os.Getenv("DLP_AGENT_ADDR"), ":8443"))
	if err != nil {
		return err
	}
	http, err := net.Listen("tcp", cmp.Or(os.Getenv("DLP_HTTP_ADDR"), ":443"))
	if err != nil {
		return err
	}
	archive, err := worm.FromEnv(ctx)
	if err != nil {
		return err
	}
	saved, err := backup.FromEnv(os.Getenv("DLP_DATABASE_URL"), set.Master)
	if err != nil {
		return err
	}
	return app.Run(ctx, app.Config{
		Pool: pool, Keys: set, Agents: agents, HTTP: http, Worm: archive, Backup: saved, BrowserExtension: os.Getenv("DLP_BROWSER_EXTENSION"),
		OIDC: admin.OIDCConfig{
			Issuer: os.Getenv("DLP_OIDC_ISSUER"), ClientID: os.Getenv("DLP_OIDC_CLIENT_ID"), ClientSecret: os.Getenv("DLP_OIDC_CLIENT_SECRET"),
			RedirectURL: strings.TrimSuffix(os.Getenv("DLP_PUBLIC_URL"), "/") + "/auth/callback",
			RequiredAMR: strings.Split(cmp.Or(os.Getenv("DLP_OIDC_AMR"), "hwk,phr,phrh,webauthn"), ","),
		},
	})
}
