// Package store mở kết nối PostgreSQL và chạy migration.
package store

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	pgxuuid "github.com/vgarvardt/pgx-google-uuid/v5"

	"congty.vn/dlp/server/internal/store/db"
	"congty.vn/dlp/server/migrations"
)

func Open(ctx context.Context, url string) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, err
	}
	if cfg.MaxConns < 32 {
		cfg.MaxConns = 32
	}
	cfg.AfterConnect = func(_ context.Context, c *pgx.Conn) error {
		pgxuuid.Register(c.TypeMap())
		return nil
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return pool, nil
}

// OpenWhenReady chờ PostgreSQL thay vì bỏ cuộc: máy chủ mất điện rồi lên lại thì database thường sẵn sàng sau,
// mà dlp-server đã thoát là không máy nào gửi được log cho tới khi có người bật tay.
// Sai mật khẩu, sai tên database hay sai cú pháp địa chỉ thì chờ cũng vô ích nên trả lỗi ngay.
func OpenWhenReady(ctx context.Context, url string) (*pgxpool.Pool, error) {
	if _, err := pgxpool.ParseConfig(url); err != nil {
		return nil, err
	}
	for try := 0; ; try++ {
		pool, err := Open(ctx, url)
		var refused *pgconn.PgError
		if err == nil || ctx.Err() != nil || errors.As(err, &refused) && (strings.HasPrefix(refused.Code, "28") || refused.Code == "3D000") {
			return pool, err
		}
		if try%30 == 0 {
			slog.Warn("chưa nối được PostgreSQL, sẽ thử lại tới khi được", "err", err)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

// CheckAppendOnly từ chối chạy server bằng role sửa được log (ví dụ superuser).
func CheckAppendOnly(ctx context.Context, pool *pgxpool.Pool) error {
	var canMutate bool
	err := pool.QueryRow(ctx, `SELECT bool_or(has_table_privilege(t, p))
		FROM unnest(ARRAY['audit_logs','audit_batches','admin_actions']) t, unnest(ARRAY['UPDATE','DELETE','TRUNCATE']) p`).Scan(&canMutate)
	if err != nil {
		return err
	}
	if canMutate {
		return errors.New("role database sửa hoặc xóa được log; server phải dùng tài khoản chỉ thuộc role dlp_app")
	}
	return nil
}

func Migrate(ctx context.Context, url string) error {
	cfg, err := pgx.ParseConfig(url)
	if err != nil {
		return err
	}
	conn := stdlib.OpenDB(*cfg)
	defer conn.Close()
	provider, err := goose.NewProvider(goose.DialectPostgres, conn, migrations.FS)
	if err != nil {
		return err
	}
	_, err = provider.Up(ctx)
	return err
}

// Tx chạy fn trong một transaction.
func Tx(ctx context.Context, pool *pgxpool.Pool, fn func(*db.Queries) error) error {
	return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error { return fn(db.New(tx)) })
}
