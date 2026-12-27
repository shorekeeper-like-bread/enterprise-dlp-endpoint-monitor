package store

import (
	"context"
	"errors"
	"net"
	"net/url"
	"os"
	"testing"
	"time"
)

func TestOpenWhenReady(t *testing.T) {
	real, err := url.Parse(os.Getenv("DLP_TEST_PG"))
	if err != nil || real.Host == "" {
		t.Skip("cần DLP_TEST_PG")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()

	// Giữ chỗ một cổng rồi đóng lại: lúc đầu bị từ chối kết nối như khi PostgreSQL chưa lên.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	late := *real
	late.Host = l.Addr().String()
	l.Close()
	const delay = 1500 * time.Millisecond
	began := time.Now()
	time.AfterFunc(delay, func() { forward(t, late.Host, real.Host) })
	pool, err := OpenWhenReady(ctx, late.String())
	if err != nil {
		t.Fatal("PostgreSQL lên muộn mà bỏ cuộc: ", err)
	}
	pool.Close()
	if time.Since(began) < delay {
		t.Fatal("nối được trước khi PostgreSQL lên, bài thử hỏng")
	}

	wrong := *real
	wrong.Path = "/khong-co-database-nay"
	began = time.Now()
	if _, err := OpenWhenReady(ctx, wrong.String()); err == nil || errors.Is(err, context.DeadlineExceeded) || time.Since(began) > 5*time.Second {
		t.Fatalf("sai tên database phải báo ngay, nhận %v sau %v", err, time.Since(began))
	}

	short, stop := context.WithTimeout(ctx, 300*time.Millisecond)
	defer stop()
	late.Host = "127.0.0.1:1"
	if _, err := OpenWhenReady(short, late.String()); err == nil {
		t.Fatal("tắt server lúc đang chờ phải dừng được")
	}
}

// forward chuyển mọi kết nối từ địa chỉ này sang địa chỉ kia tới hết test.
func forward(t *testing.T, from, to string) {
	l, err := net.Listen("tcp", from)
	if err != nil {
		t.Error(err)
		return
	}
	context.AfterFunc(t.Context(), func() { l.Close() })
	for {
		in, err := l.Accept()
		if err != nil {
			return
		}
		out, err := net.Dial("tcp", to)
		if err != nil {
			in.Close()
			continue
		}
		go pipe(in, out)
		go pipe(out, in)
	}
}

func pipe(dst, src net.Conn) {
	defer dst.Close()
	_, _ = dst.(*net.TCPConn).ReadFrom(src)
}
