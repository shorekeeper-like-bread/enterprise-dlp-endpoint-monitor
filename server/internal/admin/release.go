package admin

import (
	"errors"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"congty.vn/dlp/server/internal/release"
	"congty.vn/dlp/server/internal/store/db"
)

func (s *Server) listReleases(r *request) (any, *Action, error) {
	rows, err := r.q.ListReleases(r.Context())
	return map[string]any{"items": jsonList(rows, func(v db.ListReleasesRow) map[string]any {
		return map[string]any{
			"version": v.Version, "rollout_pct": v.RolloutPct, "created_at": v.CreatedAt, "author": v.Author, "size": v.Size, "devices": v.Devices, "failed": v.Failed,
		}
	})}, nil, err
}

func (s *Server) setReleaseRollout(r *request) (any, *Action, error) {
	var body struct {
		RolloutPct int16  `json:"rollout_pct"`
		Reason     string `json:"reason"`
	}
	if err := decode(r, &body); err != nil {
		return nil, nil, err
	}
	why, err := reason(body.Reason)
	if err != nil {
		return nil, nil, err
	}
	if body.RolloutPct < 0 || body.RolloutPct > 100 {
		return nil, nil, invalid("Tỷ lệ phát hành phải từ 0 tới 100.")
	}
	version := r.PathValue("id")
	n, err := r.q.SetReleaseRollout(r.Context(), db.SetReleaseRolloutParams{Version: version, RolloutPct: body.RolloutPct})
	if err != nil {
		return nil, nil, err
	}
	if n == 0 {
		return nil, nil, errNotFound
	}
	return nil, &Action{
		Name: "release.rollout", TargetType: "agent_release", TargetID: version, Reason: why + " (" + strconv.Itoa(int(body.RolloutPct)) + "%)",
	}, nil
}

// removableFor: chủ bật "Cho phép gỡ" rồi quên tắt thì máy tự được bảo vệ lại sau chừng này.
const removableFor = 24 * time.Hour

func (s *Server) allowUninstall(r *request) (any, *Action, error) {
	until := time.Now().Add(removableFor).UTC().Truncate(time.Second)
	a, err := s.setRemovable(r, &until, Action{Name: "device.allow_uninstall", Reason: "Bật cho phép gỡ trong 24 giờ"})
	return map[string]any{"removable_until": until}, a, err
}

func (s *Server) forbidUninstall(r *request) (any, *Action, error) {
	a, err := s.setRemovable(r, nil, Action{Name: "device.forbid_uninstall", Reason: "Tắt cho phép gỡ"})
	return nil, a, err
}

func (s *Server) setRemovable(r *request, until *time.Time, a Action) (*Action, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	n, err := r.q.SetRemovable(r.Context(), db.SetRemovableParams{ID: id, Until: until})
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, errNotFound
	}
	r.after = func() {
		s.hub.AgentChanged(id)
		s.hub.DeviceChanged(id)
	}
	a.TargetType, a.TargetID = "device", id.String()
	return &a, nil
}

func (s *Server) uninstallToken(r *request) (any, *Action, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, nil, err
	}
	var body struct {
		Reason string `json:"reason"`
	}
	if err := decode(r, &body); err != nil {
		return nil, nil, err
	}
	why, err := reason(body.Reason)
	if err != nil {
		return nil, nil, err
	}
	if _, err := r.q.GetDevice(r.Context(), id); errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, errNotFound
	} else if err != nil {
		return nil, nil, err
	}
	token, until, err := release.UninstallToken(s.signer, id, time.Now().Add(release.UninstallTTL))
	if err != nil {
		return nil, nil, err
	}
	return map[string]any{"token": token, "expires_at": until},
		&Action{Name: "device.uninstall_token", TargetType: "device", TargetID: id.String(), Reason: why}, nil
}
