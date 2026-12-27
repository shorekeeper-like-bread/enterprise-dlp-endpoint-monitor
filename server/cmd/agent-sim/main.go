// agent-sim giả lập nhiều agent để đo tải và chứng minh không mất, không trùng log.
package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"math/rand/v2"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"congty.vn/dlp/server/internal/chain"
	"congty.vn/dlp/server/internal/gen/dlpv1"
	"congty.vn/dlp/server/internal/keys"
	"congty.vn/dlp/server/internal/simagent"
	"congty.vn/dlp/server/internal/store"
)

type stats struct {
	generated, uploads, failures, throttled atomic.Int64

	mu       sync.Mutex
	ack      []time.Duration // thời gian một lần gọi UploadBatch thành công
	firstTry []time.Duration // như trên, chỉ tính batch thành công ngay lần đầu
}

func main() {
	addr := flag.String("addr", "127.0.0.1:8443", "địa chỉ cổng agent")
	name := flag.String("server-name", "dlp.congty.local", "tên miền trong chứng chỉ server")
	token := flag.String("token", "", "token ghi danh dùng nhiều lần")
	prefix := flag.String("prefix", "SIM", "tiền tố serial")
	n := flag.Int("devices", 10, "số máy")
	rate := flag.Float64("rate", 50, "tổng số event/giây")
	duration := flag.Duration("duration", 10*time.Second, "thời gian phát event")
	drain := flag.Duration("drain", 3*time.Minute, "thời gian tối đa chờ đẩy hết spool")
	flag.Parse()
	if err := run(*addr, *name, *token, *prefix, *n, *rate, *duration, *drain); err != nil {
		log.Fatal("lỗi: ", err)
	}
}

func run(addr, name, token, prefix string, n int, rate float64, duration, drain time.Duration) error {
	ctx := context.Background()
	set, err := keys.Load(os.Getenv("DLP_KEY_DIR"), []byte(os.Getenv("DLP_KEY_PASSPHRASE")))
	if err != nil {
		return err
	}
	target := simagent.Target{Addr: addr, ServerName: name, Pins: set.Pins}

	ids := make([]*simagent.Identity, n)
	if err := parallel(n, 32, func(i int) (err error) {
		ids[i], err = target.Enroll(ctx, token, fmt.Sprintf("%s-%05d", prefix, i))
		return err
	}); err != nil {
		return err
	}
	fmt.Println("ENROLLED", n)

	st := &stats{}
	spools := make([][]*simagent.Spool, n)
	ready, start := make(chan error, n), make(chan struct{})
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var agents sync.WaitGroup
	stopGenerating := make(chan struct{})
	for i, id := range ids {
		spools[i] = []*simagent.Spool{simagent.NewSpool(id, chain.StreamSecurity), simagent.NewSpool(id, chain.StreamWeb)}
		agents.Go(func() { agent(runCtx, target, id, spools[i], rate/float64(n), st, ready, start, stopGenerating) })
	}
	for range n {
		if err := <-ready; err != nil {
			return err
		}
	}
	fmt.Println("STARTED")
	began := time.Now()
	close(start)
	time.Sleep(duration)
	close(stopGenerating)
	fmt.Println("GENERATION_DONE")

	deadline, pending := time.Now().Add(drain), -1
	for time.Now().Before(deadline) {
		pending = 0
		for _, pair := range spools {
			for _, s := range pair {
				_, _, p := s.State()
				pending += p
			}
		}
		if pending == 0 {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	elapsed := time.Since(began)
	cancel()
	agents.Wait()

	mismatch, stored, err := compare(ctx, ids, spools)
	if err != nil {
		return err
	}
	out := map[string]any{
		"devices": n, "generated": st.generated.Load(), "stored": stored, "pending": pending, "mismatched_chains": mismatch,
		"uploads": st.uploads.Load(), "failed_calls": st.failures.Load(), "throttled": st.throttled.Load(),
		"events_per_second": int(float64(st.generated.Load()) / duration.Seconds()), "elapsed_s": int(elapsed.Seconds()),
		"ack_p50_ms": percentile(st.ack, 0.50), "ack_p95_ms": percentile(st.ack, 0.95), "ack_p99_ms": percentile(st.ack, 0.99),
		"ack_max_ms": percentile(st.ack, 1), "first_try_p95_ms": percentile(st.firstTry, 0.95),
	}
	raw, _ := json.Marshal(out)
	fmt.Println("RESULT", string(raw))
	if pending != 0 || mismatch != 0 || stored != st.generated.Load() {
		return errors.New("số event trong DB không khớp số đã phát")
	}
	return nil
}

func parallel(n, workers int, fn func(int) error) error {
	var wg sync.WaitGroup
	errs, next := make([]error, n), atomic.Int64{}
	for range workers {
		wg.Go(func() {
			for i := next.Add(1) - 1; i < int64(n); i = next.Add(1) - 1 {
				errs[i] = fn(int(i))
			}
		})
	}
	wg.Wait()
	return errors.Join(errs...)
}

func agent(ctx context.Context, t simagent.Target, id *simagent.Identity, spools []*simagent.Spool, rate float64, st *stats, ready chan<- error, start, stop <-chan struct{}) {
	// Hai kết nối TCP như đặc tả 1.2: log không được làm nghẽn lệnh.
	control, err := t.Dial(id)
	if err != nil {
		ready <- err
		return
	}
	defer control.Close()
	logs, err := t.Dial(id)
	if err != nil {
		ready <- err
		return
	}
	defer logs.Close()

	// Máy ghi danh bằng token nhiều lần phải chờ admin duyệt.
	for {
		_, err := dlpv1.NewPolicyClient(control).GetBundle(ctx, &dlpv1.GetBundleRequest{})
		if err == nil {
			break
		}
		if !sleep(ctx, time.Second+rand.N(time.Second)) {
			ready <- ctx.Err()
			return
		}
	}
	ready <- nil
	<-start

	var wg sync.WaitGroup
	wg.Go(func() { generate(spools, rate, st, stop) })
	wg.Go(func() { keep(ctx, func() error { return (&simagent.Locker{ID: id}).Serve(ctx, control, nil) }) })
	wg.Go(func() { keep(ctx, func() error { return heartbeat(ctx, dlpv1.NewTelemetryClient(control)) }) })
	for _, s := range spools {
		wg.Go(func() { upload(ctx, dlpv1.NewAuditClient(logs), s, st) })
	}
	wg.Wait()
}

func generate(spools []*simagent.Spool, rate float64, st *stats, stop <-chan struct{}) {
	const tick = 200 * time.Millisecond
	// Lệch pha để 1.000 máy không phát cùng một nhịp.
	due := rand.Float64()
	t := time.NewTicker(tick)
	defer t.Stop()
	for i := 0; ; {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		for due += rate * tick.Seconds(); due >= 1; due-- {
			i++
			var err error
			if i%3 == 0 {
				err = spools[1].Add("web.visit", "WEB_ACCESS", "INFO", 0, map[string]any{
					"source": "browser_ext", "browser": "chrome", "host": "docs.example.test", "path": fmt.Sprintf("/guide/chapter-%d", rand.IntN(5000)),
					"title": fmt.Sprintf("Chương %d - Tài liệu kỹ thuật", rand.IntN(5000)), "site_category": "dev_reference",
					"detail_level": "full_path", "active_s": rand.IntN(600), "visit_count": 1, "query_stripped": true,
				})
			} else {
				err = spools[0].Add("file.created", "FILE", "INFO", 0, map[string]any{
					"process_name": "Code.exe", "path": fmt.Sprintf(`D:\work\core-banking\src\module_%d\service_%d.rs`, rand.IntN(200), rand.IntN(9000)),
					"size_bytes": rand.IntN(1 << 20), "sha256": hex.EncodeToString(chain.PayloadHash(fmt.Append(nil, rand.Int64()))), "protected_repo": "core-banking",
				})
			}
			if err != nil {
				log.Print("tạo event: ", err)
				return
			}
			st.generated.Add(1)
		}
	}
}

func upload(ctx context.Context, c dlpv1.AuditClient, s *simagent.Spool, st *stats) {
	if !sleep(ctx, rand.N(5*time.Second)) {
		return
	}
	wait, retried := time.Second, false
	for ctx.Err() == nil {
		b, err := s.Batch(500)
		if err != nil {
			log.Print("ký batch: ", err)
			return
		}
		if b == nil {
			sleep(ctx, 5*time.Second)
			continue
		}
		callCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		began := time.Now()
		res, err := c.UploadBatch(callCtx, b)
		took := time.Since(began)
		cancel()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			st.failures.Add(1)
			delay := rand.N(wait) // full jitter
			for _, d := range status.Convert(err).Details() {
				if r, ok := d.(*errdetails.RetryInfo); ok {
					st.throttled.Add(1)
					delay += r.RetryDelay.AsDuration()
				}
			}
			wait, retried = min(wait*2, time.Minute), true
			sleep(ctx, delay)
			continue
		}
		if err := s.Ack(res.AckedThroughSeq); err != nil {
			log.Print(err)
			return
		}
		st.uploads.Add(1)
		st.mu.Lock()
		st.ack = append(st.ack, took)
		if !retried {
			st.firstTry = append(st.firstTry, took)
		}
		st.mu.Unlock()
		wait, retried = time.Second, false
		if len(b.Events) < 500 {
			sleep(ctx, 5*time.Second)
		}
	}
}

func heartbeat(ctx context.Context, c dlpv1.TelemetryClient) error {
	stream, err := c.Stream(ctx)
	if err != nil {
		return err
	}
	for {
		if err := stream.Send(&dlpv1.AgentTelemetry{Heartbeat: &dlpv1.Heartbeat{
			SentAt: timestamppb.Now(), AgentVersion: "sim", InternalIp: "10.0.0.1", LockState: dlpv1.LockState_LOCK_STATE_UNLOCKED,
			Health: &dlpv1.AgentHealth{Guard: "ok", SessionHelper: "ok"},
		}}); err != nil {
			return err
		}
		if !sleep(ctx, 15*time.Second) {
			return ctx.Err()
		}
	}
}

func keep(ctx context.Context, fn func() error) {
	for ctx.Err() == nil {
		fn()
		sleep(ctx, time.Second+rand.N(4*time.Second))
	}
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// compare đối chiếu trực tiếp với DB: đủ số dòng, không trùng seq, không hở seq, đúng hash đầu chuỗi.
func compare(ctx context.Context, ids []*simagent.Identity, spools [][]*simagent.Spool) (mismatch int, total int64, err error) {
	pool, err := store.Open(ctx, os.Getenv("DLP_DATABASE_URL"))
	if err != nil {
		return 0, 0, err
	}
	defer pool.Close()
	type stat struct {
		count, distinct, low, high int64
		head                       []byte
	}
	got := map[string]stat{}
	rows, err := pool.Query(ctx, `SELECT l.device_id::text || l.stream, count(*), count(DISTINCT l.seq), min(l.seq), max(l.seq), h.head_hash
		FROM audit_logs l JOIN audit_chain_heads h USING (device_id, stream) GROUP BY l.device_id, l.stream, h.head_hash`)
	if err != nil {
		return 0, 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var key string
		var s stat
		if err := rows.Scan(&key, &s.count, &s.distinct, &s.low, &s.high, &s.head); err != nil {
			return 0, 0, err
		}
		got[key] = s
	}
	for i, pair := range spools {
		for _, s := range pair {
			last, head, _ := s.State()
			g := got[ids[i].DeviceID+s.Stream]
			total += g.count
			want := int64(last)
			if g.count != want || g.distinct != want || g.high != want || (want > 0 && (g.low != 1 || !bytes.Equal(g.head, head))) {
				mismatch++
			}
		}
	}
	return mismatch, total, rows.Err()
}

func percentile(d []time.Duration, p float64) float64 {
	if len(d) == 0 {
		return 0
	}
	s := slices.Sorted(slices.Values(d))
	return float64(s[min(len(s)-1, int(float64(len(s))*p))].Microseconds()) / 1000
}
