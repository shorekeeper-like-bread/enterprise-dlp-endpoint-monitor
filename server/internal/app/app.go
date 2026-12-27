// Package app ghép các dịch vụ thành một tiến trình: cổng gRPC cho agent, cổng HTTPS cho dashboard.
package app

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"

	"congty.vn/dlp/server/internal/admin"
	"congty.vn/dlp/server/internal/agentauth"
	"congty.vn/dlp/server/internal/backup"
	"congty.vn/dlp/server/internal/command"
	"congty.vn/dlp/server/internal/enroll"
	"congty.vn/dlp/server/internal/gen/dlpv1"
	"congty.vn/dlp/server/internal/guard"
	"congty.vn/dlp/server/internal/ingest"
	"congty.vn/dlp/server/internal/keys"
	"congty.vn/dlp/server/internal/live"
	"congty.vn/dlp/server/internal/pki"
	"congty.vn/dlp/server/internal/policy"
	"congty.vn/dlp/server/internal/release"
	"congty.vn/dlp/server/internal/store"
	"congty.vn/dlp/server/internal/store/db"
	"congty.vn/dlp/server/internal/trust"
	"congty.vn/dlp/server/internal/webui"
	"congty.vn/dlp/server/internal/worm"
)

const (
	partitionMonthsAhead = 3
	probeWindow          = 15 * time.Minute
	maxWrongCodes        = 10
	// Mã cài dài 256 bit nên không dò được; mức này chỉ để lộ kẻ đang thử. Đặt cao vì cả văn phòng có thể đi ra
	// bằng một địa chỉ, và máy cầm mã hết hạn cứ vài phút lại thử.
	maxWrongTokens = 1000
)

type Config struct {
	Pool   *pgxpool.Pool
	Keys   *keys.Set
	OIDC   admin.OIDCConfig
	Agents net.Listener   // gRPC, mTLS
	HTTP   net.Listener   // dashboard
	Worm   worm.Store     // nil thì không neo log
	Backup *backup.Config // nil thì không tự sao lưu
	// BrowserExtension là "<id>;<update url>", rỗng thì lệnh cài không kèm extension.
	BrowserExtension string
}

// installProperties là tham số cài agent điền sẵn mọi thứ trừ mã.
func installProperties(c Config) string {
	u, err := url.Parse(c.OIDC.RedirectURL)
	_, port, err2 := net.SplitHostPort(c.Agents.Addr().String())
	if err != nil || err2 != nil {
		return ""
	}
	pins := make([]string, len(c.Keys.Pins))
	for i, p := range c.Keys.Pins {
		pins[i] = hex.EncodeToString(p)
	}
	s := fmt.Sprintf(`SERVER_ADDR=%s SERVER_NAME=%s CA_PINS="%s"`, net.JoinHostPort(u.Hostname(), port), u.Hostname(), strings.Join(pins, ","))
	if c.Keys.Release != nil {
		s += fmt.Sprintf(" RELEASE_KEY=%x", []byte(c.Keys.Release))
	}
	if c.BrowserExtension != "" {
		s += fmt.Sprintf(` BROWSER_EXTENSION="%s"`, c.BrowserExtension)
	}
	return s
}

// httpLog bỏ lỗi bắt tay TLS: kẻ quét cổng tạo ra bao nhiêu dòng cũng được, làm đầy nhật ký và che lỗi thật.
type httpLog struct{}

func (httpLog) Write(p []byte) (int, error) {
	if !bytes.Contains(p, []byte("TLS handshake error")) {
		slog.Error("HTTP", "err", string(bytes.TrimSpace(p)))
	}
	return len(p), nil
}

// Run chạy tới khi ctx bị hủy hoặc một cổng hỏng.
func Run(ctx context.Context, c Config) error {
	if err := store.CheckAppendOnly(ctx, c.Pool); err != nil {
		return err
	}
	q := db.New(c.Pool)
	if err := q.EnsureAuditPartitions(ctx, partitionMonthsAhead); err != nil {
		return err
	}
	auth := agentauth.New(q)
	hub := live.NewHub()
	trusted, err := trust.Sync(ctx, c.Pool, c.Keys)
	if err != nil {
		return err
	}
	policies := &policy.Service{Pool: c.Pool, Signer: c.Keys.Command, Published: hub.PolicyChanged, Trust: trust.Next(q)}
	if err := policies.Seed(ctx); err != nil {
		return err
	}
	if err := policies.Resign(ctx); err != nil {
		return err
	}
	commands := &command.Service{Pool: c.Pool, Signer: c.Keys.Command}
	probing := func(limit int, what string) *guard.Guard {
		return &guard.Guard{Max: limit, Window: probeWindow, Tripped: func(from netip.Prefix) {
			slog.Warn("chặn nguồn thử sai nhiều lần", "from", from, "what", what)
			// Không dùng context của yêu cầu: kẻ dò ngắt kết nối là báo động bị hủy theo.
			raise(ctx, q, "probing", fmt.Sprintf("Địa chỉ %s thử sai %s %d lần nên đã bị chặn %d phút. Nếu không phải người của bạn thì có kẻ đang dò.", from.Addr(), what, limit, int(probeWindow.Minutes())))
		}}
	}
	dashboard, err := admin.New(admin.Config{
		Pool: c.Pool, OIDC: c.OIDC, Commands: commands, Policies: policies, Agents: auth, Hub: hub, Master: c.Keys.Master, Signer: c.Keys.Command, UI: webui.Handler(), Install: installProperties(c),
		Codes: probing(maxWrongCodes, "mã kích hoạt máy"),
	})
	if err != nil {
		return err
	}
	commands.Changed = dashboard.CommandChanged

	g := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(pki.AgentServerTLS(c.Keys.Server, c.Keys.DeviceCAs...))),
		grpc.UnaryInterceptor(auth.Unary), grpc.StreamInterceptor(auth.Stream),
		// Ai cũng nối được vào cổng này để ghi danh, nên mỗi kết nối chỉ được dùng ít tài nguyên và không được treo mãi.
		// Máy đang chạy luôn mở luồng heartbeat nên không bị tính là rảnh.
		grpc.ConnectionTimeout(10*time.Second), grpc.MaxConcurrentStreams(100), grpc.MaxHeaderListSize(16<<10),
		grpc.KeepaliveParams(keepalive.ServerParameters{Time: 30 * time.Second, Timeout: 10 * time.Second, MaxConnectionIdle: 15 * time.Minute}),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: 10 * time.Second, PermitWithoutStream: true}),
	)
	dlpv1.RegisterEnrollmentServer(g, &enroll.Service{
		Pool: c.Pool, CA: c.Keys.CA, Pins: c.Keys.Pins, Master: c.Keys.Master,
		SigningKeys: c.Keys.SigningKeys, TrustVersion: trusted, Changed: hub.DeviceChanged,
		Tokens: probing(maxWrongTokens, "mã cài phần mềm"),
	})
	dlpv1.RegisterAuditServer(g, ingest.New(c.Pool, func(device uuid.UUID, stream string, rows []db.InsertAuditLogsParams) {
		dashboard.StoredEvents(device, stream, rows)
		if slices.ContainsFunc(rows, func(r db.InsertAuditLogsParams) bool { return r.EventType == ingest.AutoLocked }) {
			dashboard.CommandChanged(device, uuid.Nil)
			if err := policies.Breaker(ctx); err != nil && ctx.Err() == nil {
				slog.Error("cầu dao", "err", err)
			}
		}
	}))
	dlpv1.RegisterTelemetryServer(g, &live.Service{Queries: q, Hub: hub, Signer: c.Keys.Command})
	dlpv1.RegisterCommandServer(g, commands)
	dlpv1.RegisterPolicyServer(g, policies)
	dlpv1.RegisterUpdateServer(g, &release.Service{Pool: c.Pool})

	h := &http.Server{
		Handler: dashboard, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute,
		// Đủ để tải file cài qua mạng chậm; WebSocket tự đặt hạn riêng.
		WriteTimeout: 5 * time.Minute, MaxHeaderBytes: 32 << 10,
		ErrorLog: log.New(httpLog{}, "", 0),
	}
	httpTLS := tls.NewListener(c.HTTP, &tls.Config{
		MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{c.Keys.Server}, NextProtos: []string{"http/1.1"},
	})

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	failed := make(chan error, 2)
	go func() { failed <- g.Serve(c.Agents) }()
	go func() { failed <- h.Serve(httpTLS) }()
	go housekeeping(ctx, c, q, policies, dashboard)
	go backups(ctx, c.Backup, q)
	go audits(ctx, c, q)
	go dashboard.Run(ctx)
	slog.Info("dlp-server sẵn sàng", "agent", c.Agents.Addr().String(), "dashboard", c.HTTP.Addr().String())

	select {
	case err = <-failed:
	case <-ctx.Done():
	}
	cancel()
	// Stream của agent không tự đóng, nên không dùng GracefulStop; agent giữ log tới khi có ACK.
	g.Stop()
	hub.Close()
	shutdown, done := context.WithTimeout(context.Background(), 5*time.Second)
	defer done()
	stopped := h.Shutdown(shutdown)
	if errors.Is(stopped, context.DeadlineExceeded) {
		// Kết nối mở sẵn mà chưa gửi gì cũng bị tính là bận trong 5 giây; hết hạn thì cắt luôn.
		stopped = h.Close()
	}
	return errors.Join(err, stopped)
}
