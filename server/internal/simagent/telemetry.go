package simagent

import (
	"cmp"
	"context"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/timestamppb"

	"congty.vn/dlp/server/internal/gen/dlpv1"
)

// Beater gửi heartbeat và vào chế độ live khi server yêu cầu, như agent thật.
type Beater struct {
	Every  time.Duration // nhịp thường
	IP     string
	Risk   uint32
	Live   func() *dlpv1.LiveActivity
	OnMode func(live bool)
	// Changed báo có thay đổi cần gửi ngay khi đang live.
	Changed <-chan struct{}
}

func (b *Beater) Serve(ctx context.Context, conn grpc.ClientConnInterface) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stream, err := dlpv1.NewTelemetryClient(conn).Stream(ctx)
	if err != nil {
		return err
	}
	modes, permits, failed := make(chan time.Duration, 8), make(chan bool, 8), make(chan error, 1)
	go func() {
		for {
			m, err := stream.Recv()
			if err != nil {
				failed <- err
				return
			}
			if s := m.GetSetLiveMode(); s != nil {
				modes <- time.Duration(s.TtlS) * time.Second
			}
			if p := m.GetUninstallPermit(); p != nil {
				permits <- p.Token != ""
			}
		}
	}()
	var until time.Time
	live, removable, told := false, false, true
	beat := func() error {
		h := &dlpv1.Heartbeat{SentAt: timestamppb.Now(), AgentVersion: "1.0.0-sim", InternalIp: cmp.Or(b.IP, "10.20.4.12"), Capabilities: []string{"live"},
			Health: &dlpv1.AgentHealth{Guard: "ok", SessionHelper: "ok", BrowserExt: map[string]string{"chrome": "connected"}, UninstallAllowed: removable}}
		full := b.Live()
		h.RiskScore = b.Risk
		if live {
			h.Live = full
		} else {
			h.Live = &dlpv1.LiveActivity{Foreground: &dlpv1.ForegroundApp{ProcessName: full.GetForeground().GetProcessName()}}
		}
		return stream.Send(&dlpv1.AgentTelemetry{Heartbeat: h})
	}
	setLive := func(on bool) {
		if live != on && b.OnMode != nil {
			b.OnMode(on)
		}
		live = on
	}
	if err := beat(); err != nil {
		return err
	}
	slow, fast := time.NewTicker(b.Every), time.NewTicker(time.Second)
	defer slow.Stop()
	defer fast.Stop()
	for {
		send := false
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-failed:
			return err
		case ttl := <-modes:
			until = time.Now().Add(ttl)
			setLive(ttl > 0)
			send = live
		case on := <-permits:
			// Để nhịp một giây gửi: server bỏ gói tới quá sát gói trước.
			told = told && on == removable
			removable = on
		case <-b.Changed:
			send = live
		case <-slow.C:
			send = !live
		case <-fast.C:
			if live && time.Now().After(until) {
				setLive(false)
			}
			send, told = live || !told, true
		}
		if send {
			if err := beat(); err != nil {
				return err
			}
		}
	}
}
