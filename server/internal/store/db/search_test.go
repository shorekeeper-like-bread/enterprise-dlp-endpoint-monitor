package db_test

import (
	"context"
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"congty.vn/dlp/server/internal/store/db"
)

// Chạy bằng `python scripts/dev.py search`: cần cơ sở dữ liệu 10 triệu dòng dựng sẵn.
func TestSearchLatency(t *testing.T) {
	url := os.Getenv("DLP_SEARCH_URL")
	if url == "" {
		t.Skip("chỉ chạy qua dev.py search")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	q := db.New(pool)
	var devices []uuid.UUID
	if err := pool.QueryRow(ctx, "SELECT array_agg(id) FROM devices").Scan(&devices); err != nil {
		t.Fatal(err)
	}
	r := rand.New(rand.NewPCG(1, 2))
	device := func() *uuid.UUID { return &devices[r.IntN(len(devices))] }
	kinds := []struct {
		name string
		make func(f *db.AuditFilter)
	}{
		{"không có kết quả", func(f *db.AuditFilter) { f.Text = "khong-ton-tai-" + uuid.NewString()[:8] }},
		{"một file cụ thể", func(f *db.AuditFilter) { f.Text = fmt.Sprintf("bao-cao-%d.7z", r.IntN(10_000_000)) }},
		{"remote hiếm", func(f *db.AuditFilter) { f.Text = fmt.Sprintf("nguoi-dung-%d/", r.IntN(2000)) }},
		{"tiến trình phổ biến", func(f *db.AuditFilter) { f.Text = "code.exe" }},
		{"3 ký tự", func(f *db.AuditFilter) { f.Text = "7z." }},
		{"3 ký tự hiếm", func(f *db.AuditFilter) { f.Text = "qzx" }},
		{"phổ biến trong một máy", func(f *db.AuditFilter) { f.Text, f.DeviceID = "github.com", device() }},
		{"hiếm trong một máy", func(f *db.AuditFilter) { f.Text, f.DeviceID = "nguoi-dung-7", device() }},
		{"hiếm trong một loại", func(f *db.AuditFilter) {
			f.Text, f.Categories = fmt.Sprintf("bao-cao-%d.", r.IntN(1_000_000)), []string{"USB"}
		}},
		{"mức cao có chữ", func(f *db.AuditFilter) { f.Text, f.MinSeverity = "github.com", 2 }},
		{"chỉ lọc máy", func(f *db.AuditFilter) { f.DeviceID = device() }},
		{"trang giữa", func(f *db.AuditFilter) {
			f.Text = "github.com"
			f.Before = &db.AuditCursor{ReceivedAt: f.To.Add(-time.Duration(r.IntN(6*24)) * time.Hour), DeviceID: *device()}
		}},
	}
	var all []time.Duration
	for _, k := range kinds {
		var took []time.Duration
		var worst db.AuditFilter
		for range 15 {
			f := db.AuditFilter{Stream: "SECURITY", To: time.Now(), Limit: 50}
			f.From = f.To.Add(-7 * 24 * time.Hour)
			k.make(&f)
			began := time.Now()
			if _, err := q.SearchAudit(ctx, f); err != nil {
				t.Fatal(k.name, err)
			}
			d := time.Since(began)
			if len(took) == 0 || d > slices.Max(took) {
				worst = f
			}
			took = append(took, d)
		}
		all = append(all, took...)
		slices.Sort(took)
		fmt.Printf("%-26s p50 %7.1f ms, chậm nhất %7.1f ms\n", k.name, ms(took[len(took)/2]), ms(took[len(took)-1]))
		if took[len(took)-1] > time.Second || k.name == "một file cụ thể" {
			sql, args := worst.SQL()
			rows, err := pool.Query(ctx, "EXPLAIN (ANALYZE, BUFFERS) "+sql, args...)
			if err != nil {
				t.Fatal(err)
			}
			for rows.Next() {
				var line string
				if err := rows.Scan(&line); err != nil {
					t.Fatal(err)
				}
				if len(line) > 220 {
					line = line[:220]
				}
				fmt.Println("    ", strings.ToValidUTF8(line, ""))
			}
		}
	}
	slices.Sort(all)
	p95 := all[len(all)*95/100]
	fmt.Printf("TỔNG %d lần tìm: p50 %.1f ms, p95 %.1f ms, chậm nhất %.1f ms\n", len(all), ms(all[len(all)/2]), ms(p95), ms(all[len(all)-1]))
	if p95 > 2*time.Second {
		t.Errorf("p95 %v, cần không quá 2 giây", p95)
	}
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }
