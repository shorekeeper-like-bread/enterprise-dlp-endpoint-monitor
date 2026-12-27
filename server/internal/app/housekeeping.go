package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"congty.vn/dlp/server/internal/admin"
	"congty.vn/dlp/server/internal/anchor"
	"congty.vn/dlp/server/internal/backup"
	"congty.vn/dlp/server/internal/policy"
	"congty.vn/dlp/server/internal/store/db"
	"congty.vn/dlp/server/internal/verify"
	"congty.vn/dlp/server/internal/worm"
)

const (
	// Đủ lâu để máy đổi mạng Wi-Fi hay server khởi động lại không thành sự cố.
	quiet = 15 * time.Minute
	// Cùng lúc mất nhiều máy là hỏng mạng hoặc hỏng server, không phải từng người tắt agent.
	outageMin, outageShare = 10, 10
	anchorLate             = time.Hour
	// Chờ máy trạm gửi bù xong rồi mới đọc cả DB. Hai luồng: chạy lâu hơn nhưng không giành ổ đĩa với việc nhận log.
	auditDelay, auditWorkers = 15 * time.Minute, 2
	auditAnchors             = 8 * 24 * time.Hour
	auditStore               = 30 * time.Minute
	auditLogged              = 50
	silentRule               = "R-OPS-03"
	silentScore              = 40
	silentSummary            = "Máy đang chạy bỗng mất liên lạc, không báo tắt máy"
)

func housekeeping(ctx context.Context, c Config, q *db.Queries, policies *policy.Service, dashboard *admin.Server) {
	minute, day, anchors := time.NewTicker(time.Minute), time.NewTicker(24*time.Hour), time.NewTicker(anchor.Every)
	defer minute.Stop()
	defer day.Stop()
	defer anchors.Stop()
	started, anchored := time.Now(), time.Now()
	if c.Worm == nil {
		slog.Warn("chưa cấu hình kho WORM (DLP_WORM_URL): chủ sở hữu database xóa hoặc viết lại log sẽ không bị phát hiện")
	}
	for {
		var err error
		select {
		case <-ctx.Done():
			return
		case <-minute.C:
			if _, err = q.ExpireCommands(ctx); err == nil {
				err = errors.Join(q.PurgeSessions(ctx), policies.Breaker(ctx))
			}
			// Server vừa bật thì máy nào cũng "im lặng"; chờ chúng nối lại đã.
			if time.Since(started) > quiet {
				err = errors.Join(err, Silent(ctx, q, func(id uuid.UUID) { dashboard.CommandChanged(id, uuid.Nil) }))
			}
		case <-anchors.C:
			if c.Worm == nil {
				continue
			}
			attempt, cancel := context.WithTimeout(ctx, time.Minute)
			err = anchor.Run(attempt, c.Pool, c.Worm)
			cancel()
			if err == nil {
				anchored = time.Now()
			} else if time.Since(anchored) > anchorLate {
				raise(ctx, q, "anchor", "Hơn một giờ chưa neo được log ra kho WORM.")
			}
		case <-day.C:
			if err = q.EnsureAuditPartitions(ctx, partitionMonthsAhead); err != nil {
				raise(ctx, q, "partition", "Không tạo được phân vùng log cho tháng tới. Hết phân vùng thì server ngừng nhận log.")
			}
		}
		if err != nil && ctx.Err() == nil {
			slog.Error("việc định kỳ", "err", err)
		}
	}
}

// raise mở một báo động chung; mỗi loại chỉ có một cái đang chờ xử lý.
func raise(ctx context.Context, q *db.Queries, kind, summary string) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if _, err := q.RaiseFleetAlert(ctx, db.RaiseFleetAlertParams{ID: uuid.Must(uuid.NewV7()), Kind: kind, Summary: summary}); err != nil {
		slog.Error("mở báo động", "kind", kind, "summary", summary, "err", err)
	}
}

// backups sao lưu khi bản mới nhất đã quá một ngày. Nhìn vào file có thật nên tắt bật server không làm lỡ lịch;
// lần nào hỏng thì giờ sau thử lại.
func backups(ctx context.Context, b *backup.Config, q *db.Queries) {
	if b == nil {
		slog.Warn("chưa cấu hình sao lưu tự động (DLP_BACKUP_DIR): hỏng ổ đĩa là mất hết dữ liệu")
		return
	}
	tick := time.NewTicker(time.Hour)
	defer tick.Stop()
	for {
		last, err := b.Last()
		if err == nil && time.Since(last) >= backup.Every {
			var path string
			if path, err = b.Run(ctx); err == nil {
				slog.Info("đã sao lưu", "file", path)
			}
		}
		if err != nil && ctx.Err() == nil {
			slog.Error("sao lưu", "err", err)
			when := "Chưa có bản nào"
			if !last.IsZero() {
				when = "Bản gần nhất lúc " + last.Local().Format("15:04 02/01/2006")
			}
			raise(ctx, q, "backup", "Sao lưu tự động bị lỗi. "+when+". Lý do nằm trong nhật ký của máy chủ; hệ thống thử lại mỗi giờ.")
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// audits tự kiểm nhật ký mỗi ngày, vì chủ hệ thống dùng web chứ không gõ `dlpctl verify-chain`.
// Lịch nằm trong bộ nhớ, không nằm trong DB: người sửa được DB không được phép khai là "vừa kiểm xong".
func audits(ctx context.Context, c Config, q *db.Queries) {
	wait := time.NewTimer(auditDelay)
	defer wait.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-wait.C:
		}
		began := time.Now()
		if n, err := Audit(ctx, c.Pool, c.Worm); err == nil {
			slog.Info("đã tự kiểm nhật ký", "problems", n, "took", time.Since(began).Round(time.Second))
		} else if ctx.Err() == nil {
			slog.Error("tự kiểm nhật ký", "err", err)
			raise(ctx, q, "verify", "Chưa tự kiểm được nhật ký có bị sửa hay không. Lý do nằm trong nhật ký của máy chủ; hệ thống thử lại sau một ngày.")
		}
		wait.Reset(24 * time.Hour)
	}
}

// Audit tính lại mọi chuỗi hash, đối chiếu kho WORM nếu có, và báo động khi có chỗ không khớp. Trả số chỗ không khớp.
func Audit(ctx context.Context, pool *pgxpool.Pool, archive worm.Store) (int, error) {
	q := db.New(pool)
	r, err := verify.All(ctx, pool, auditWorkers)
	if err != nil {
		return 0, err
	}
	problems := r.Problems
	var broken error
	if archive != nil {
		// Kho treo hay hỏng thì vẫn phải báo những gì đã thấy trong DB, nên kho có hạn giờ riêng.
		limited, cancel := context.WithTimeout(ctx, auditStore)
		w, err := anchor.Verify(limited, q, archive, time.Now().Add(-auditAnchors))
		cancel()
		problems, broken = append(problems, w.Problems...), err
	}
	if len(problems) == 0 {
		return 0, broken
	}
	machines := map[string]bool{}
	for i, p := range problems {
		if p.DeviceID != "" {
			machines[p.DeviceID] = true
		}
		if i < auditLogged {
			slog.Error("nhật ký không khớp", "device", p.DeviceID, "stream", p.Stream, "seq", p.Seq, "kind", p.Kind)
		}
	}
	raise(ctx, q, "tamper", fmt.Sprintf("Tự kiểm thấy %d chỗ nhật ký không khớp bản gốc, thuộc %d máy. Có người sửa hoặc xóa trong máy chủ, hoặc ổ đĩa hỏng. Đừng sửa gì, làm theo mục 8 của tài liệu vận hành.", len(problems), len(machines)))
	return len(problems), broken
}

// Silent mở sự cố cho máy đang chạy bỗng im lặng và đóng sự cố của máy đã trở lại mà log vẫn liền mạch.
// Kẻ có quyền quản trị trên máy luôn tắt được agent, nên đây là lớp phát hiện đáng tin nhất.
func Silent(ctx context.Context, q *db.Queries, changed func(uuid.UUID)) error {
	back, err := q.CloseReturned(ctx)
	if err != nil {
		return err
	}
	for _, id := range back {
		changed(id)
	}
	gone, err := q.SilentDevices(ctx, pgtype.Interval{Microseconds: quiet.Microseconds(), Valid: true})
	if err != nil || len(gone) == 0 {
		return err
	}
	total, err := q.CountActiveDevices(ctx)
	if err != nil {
		return err
	}
	if n := int64(len(gone)); n > max(outageMin, total*outageShare/100) {
		raise(ctx, q, "outage", fmt.Sprintf("%d máy cùng mất liên lạc. Kiểm tra mạng và máy chủ trước khi nghĩ tới can thiệp.", n))
		return nil
	}
	for _, d := range gone {
		if err := q.OpenIncidentOnce(ctx, db.OpenIncidentOnceParams{ID: uuid.Must(uuid.NewV7()), DeviceID: d.ID, MaxScore: silentScore, RuleID: silentRule, Summary: silentSummary}); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		changed(d.ID)
	}
	return nil
}
