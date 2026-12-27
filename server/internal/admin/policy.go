package admin

import (
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"congty.vn/dlp/server/internal/policy"
	"congty.vn/dlp/server/internal/store/db"
)

func policyError(err error) error {
	var bad policy.Invalid
	switch {
	case errors.As(err, &bad):
		return invalid(string(bad))
	case errors.Is(err, policy.ErrStale):
		return conflict("Luật hoặc policy vừa được thay đổi, hãy tải lại rồi sửa trên bản mới.")
	}
	return err
}

func (s *Server) listRules(r *request) (any, *Action, error) {
	rules, err := s.policies.Rules(r.Context(), r.q)
	return map[string]any{"items": rules}, nil, err
}

func (s *Server) saveRule(r *request) (any, *Action, error) {
	var body struct {
		Rule   policy.Rule `json:"rule"`
		Reason string      `json:"reason"`
	}
	if err := decode(r, &body); err != nil {
		return nil, nil, err
	}
	why, err := reason(body.Reason)
	if err != nil {
		return nil, nil, err
	}
	saved, err := s.policies.SaveRule(r.Context(), r.q, body.Rule, r.who.UserID)
	if err != nil {
		return nil, nil, policyError(err)
	}
	return saved, &Action{Name: "rule.save", TargetType: "rule", TargetID: saved.RuleID + "@" + strconv.Itoa(int(saved.Version)), Reason: why}, nil
}

func (s *Server) ruleHistory(r *request) (any, *Action, error) {
	rows, err := r.q.ListRuleVersions(r.Context(), r.PathValue("id"))
	if err != nil {
		return nil, nil, err
	}
	if len(rows) == 0 {
		return nil, nil, errNotFound
	}
	return map[string]any{"items": jsonList(rows, func(v db.ListRuleVersionsRow) map[string]any {
		return map[string]any{"version": v.Version, "mode": v.Mode, "author": v.Author, "created_at": v.CreatedAt, "definition": json.RawMessage(v.Definition)}
	})}, nil, nil
}

func (s *Server) listBundles(r *request) (any, *Action, error) {
	rows, err := r.q.ListBundles(r.Context())
	if err != nil {
		return nil, nil, err
	}
	version, settings, err := s.policies.Settings(r.Context(), r.q)
	return map[string]any{
		"version": version, "settings": settings,
		"items": jsonList(rows, func(b db.ListBundlesRow) map[string]any {
			return map[string]any{"version": b.Version, "rollout_pct": b.RolloutPct, "author": b.Author, "created_at": b.CreatedAt, "devices": b.Devices}
		}),
	}, nil, err
}

func (s *Server) publishBundle(r *request) (any, *Action, error) {
	var body struct {
		BaseVersion int64           `json:"base_version"`
		Settings    policy.Settings `json:"settings"`
		RolloutPct  int16           `json:"rollout_pct"`
		Reason      string          `json:"reason"`
	}
	if err := decode(r, &body); err != nil {
		return nil, nil, err
	}
	why, err := reason(body.Reason)
	if err != nil {
		return nil, nil, err
	}
	version, err := s.policies.Publish(r.Context(), r.q, body.BaseVersion, body.Settings, body.RolloutPct, r.who.UserID)
	if err != nil {
		return nil, nil, policyError(err)
	}
	r.after = s.hub.PolicyChanged
	return map[string]any{"version": version}, &Action{
		Name: "policy.publish", TargetType: "policy_bundle", TargetID: strconv.FormatInt(version, 10),
		Reason: why + " (phát hành " + strconv.Itoa(int(body.RolloutPct)) + "%)",
	}, nil
}

func (s *Server) setRollout(r *request) (any, *Action, error) {
	version, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		return nil, nil, errNotFound
	}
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
	if err := s.policies.SetRollout(r.Context(), r.q, version, body.RolloutPct); err != nil {
		return nil, nil, policyError(err)
	}
	r.after = s.hub.PolicyChanged
	return nil, &Action{
		Name: "policy.rollout", TargetType: "policy_bundle", TargetID: strconv.FormatInt(version, 10),
		Reason: why + " (" + strconv.Itoa(int(body.RolloutPct)) + "%)",
	}, nil
}

func (s *Server) ackAlert(r *request) (any, *Action, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, nil, err
	}
	n, err := r.q.AckFleetAlert(r.Context(), db.AckFleetAlertParams{ID: id, AckedBy: &r.who.UserID})
	if err != nil {
		return nil, nil, err
	}
	if n == 0 {
		return nil, nil, errNotFound
	}
	r.after = func() {
		s.overviewMu.Lock()
		defer s.overviewMu.Unlock()
		s.overview.at = time.Time{}
	}
	return nil, &Action{Name: "fleet_alert.ack", TargetType: "fleet_alert", TargetID: id.String()}, nil
}
