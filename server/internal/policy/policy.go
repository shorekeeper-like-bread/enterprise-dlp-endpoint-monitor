// Package policy quản lý luật, ký gói policy và trả cho từng máy theo tỷ lệ phát hành.
package policy

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"congty.vn/dlp/server/internal/adminlog"
	"congty.vn/dlp/server/internal/agentauth"
	"congty.vn/dlp/server/internal/chain"
	"congty.vn/dlp/server/internal/gen/dlpv1"
	"congty.vn/dlp/server/internal/keyfile"
	"congty.vn/dlp/server/internal/store"
	"congty.vn/dlp/server/internal/store/db"
)

// Bản sao của shared-proto/rules, do dev.py gen chép; test kiểm hai nơi giống nhau.
var (
	//go:embed default-rules.json
	defaultRules []byte
	//go:embed default-policy.json
	defaultMonitor []byte
)

// System là người thực hiện của những việc server tự làm.
var System = uuid.MustParse("00000000-0000-0000-0000-000000000001")

const (
	trial = 14 * 24 * time.Hour // thời gian chạy thử bắt buộc trước khi một luật được khóa máy
	all   = 100
)

type Service struct {
	dlpv1.UnimplementedPolicyServer
	Pool   *pgxpool.Pool
	Signer keyfile.Signer
	// Published báo có gói mới để máy đang nối tải ngay.
	Published func()
	// Trust trả bộ pin và khóa ký kế tiếp của một máy; nil khi máy đã có bản mới nhất.
	Trust func(ctx context.Context, device uuid.UUID, have uint64) (*dlpv1.SignedEnvelope, error)
}

// Seed nạp luật mặc định vào DB lần đầu; luật đã có thì giữ nguyên.
func (s *Service) Seed(ctx context.Context) error {
	rules, err := parseRules(defaultRules)
	if err != nil {
		return err
	}
	q := db.New(s.Pool)
	for _, r := range rules {
		p := insertParams(r, System)
		if err := q.SeedRule(ctx, db.SeedRuleParams{RuleID: p.RuleID, Version: p.Version, Mode: p.Mode, Definition: p.Definition, CreatedBy: p.CreatedBy}); err != nil {
			return err
		}
	}
	return nil
}

func parseRules(raw []byte) (rules []Rule, err error) {
	if err := strict(raw, &rules); err != nil {
		return nil, err
	}
	for _, r := range rules {
		if err := r.check(); err != nil {
			return nil, err
		}
	}
	return rules, nil
}

func insertParams(r Rule, by uuid.UUID) db.InsertRuleParams {
	raw, err := json.Marshal(r)
	if err != nil {
		panic(err) // Rule chỉ có kiểu cơ bản và JSON đã kiểm
	}
	return db.InsertRuleParams{RuleID: r.RuleID, Version: r.Version, Mode: r.Mode, Definition: raw, CreatedBy: by}
}

// Bucket chia máy vào 100 nhóm cố định để phát hành theo tỷ lệ.
func Bucket(device uuid.UUID) int32 {
	h := fnv.New32a()
	h.Write(device[:])
	return int32(h.Sum32() % 100)
}

func (s *Service) GetBundle(ctx context.Context, req *dlpv1.GetBundleRequest) (*dlpv1.GetBundleResponse, error) {
	device := agentauth.From(ctx).DeviceID
	trust, err := s.Trust(ctx, device, req.CurrentTrustVersion)
	if err != nil {
		return nil, agentauth.Internal("đọc bộ khóa tin cậy", err)
	}
	b, err := db.New(s.Pool).GetPolicyBundleFor(ctx, Bucket(device))
	// Agent không nhận bản cũ hơn bản đang dùng nên không gửi.
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && uint64(b.Version) <= req.CurrentVersion) {
		return &dlpv1.GetBundleResponse{Trust: trust}, nil
	}
	if err != nil {
		return nil, agentauth.Internal("đọc policy", err)
	}
	return &dlpv1.GetBundleResponse{Trust: trust, Bundle: &dlpv1.SignedEnvelope{Payload: b.Payload, Signature: b.Signature, KeyId: b.KeyID}}, nil
}

// Current là luật mới nhất cùng số liệu chạy thử của nó.
type Current struct {
	Rule
	ChangedAt     time.Time  `json:"changed_at"`
	TrialSince    *time.Time `json:"trial_since"` // chạy thử với đúng điều kiện này từ lúc nào
	Incidents     int64      `json:"incidents"`
	FalsePositive int64      `json:"false_positive"`
	Blocker       string     `json:"blocker"`           // vì sao chưa được bật enforce, rỗng nếu được
	PublishedMode string     `json:"published_mode"`    // chế độ trong gói mới nhất
	Published     int32      `json:"published_version"` // 0 nếu gói mới nhất chưa có luật này
}

// Rules trả luật hiện hành. Luật vừa sửa chỉ tới máy khi phát hành gói mới.
func (s *Service) Rules(ctx context.Context, q *db.Queries) ([]Current, error) {
	rows, err := q.ListCurrentRules(ctx)
	if err != nil {
		return nil, err
	}
	stats, err := q.RuleIncidents(ctx)
	if err != nil {
		return nil, err
	}
	_, published, err := settingsOf(q.LatestBundle(ctx))
	if err != nil {
		return nil, err
	}
	out := make([]Current, len(rows))
	for i, row := range rows {
		c := Current{ChangedAt: row.CreatedAt}
		if err := json.Unmarshal(row.Definition, &c.Rule); err != nil {
			return nil, err
		}
		if j := slices.IndexFunc(published, func(r Rule) bool { return r.RuleID == c.RuleID }); j >= 0 {
			c.Published, c.PublishedMode = published[j].Version, published[j].Mode
		}
		if c.TrialSince, err = trialSince(ctx, q, c.Rule); err != nil {
			return nil, err
		}
		var falseCritical int64
		for _, st := range stats {
			if st.RuleID == c.RuleID {
				c.Incidents, c.FalsePositive, falseCritical = st.Total, st.FalsePositive, st.FalseCritical
			}
		}
		switch {
		case c.TrialSince == nil:
			c.Blocker = "Luật phải chạy ở chế độ theo dõi 14 ngày trước."
		case time.Since(*c.TrialSince) < trial:
			c.Blocker = "Còn chạy thử tới " + c.TrialSince.Add(trial).Format("02/01/2006") + "."
		case falseCritical > 0:
			c.Blocker = "Trong 14 ngày qua có lần suýt khóa nhầm."
		case c.FalsePositive*20 >= max(c.Incidents, 1) && c.FalsePositive > 0:
			c.Blocker = "Tỷ lệ báo động giả trong 14 ngày qua từ 5% trở lên."
		}
		out[i] = c
	}
	return out, nil
}

// trialSince đi ngược lịch sử tới phiên bản đầu tiên có cùng điều kiện mà không bị tắt giữa chừng.
func trialSince(ctx context.Context, q *db.Queries, now Rule) (*time.Time, error) {
	versions, err := q.ListRuleVersions(ctx, now.RuleID)
	if err != nil {
		return nil, err
	}
	var since *time.Time
	for _, v := range versions {
		var r Rule
		if err := json.Unmarshal(v.Definition, &r); err != nil {
			return nil, err
		}
		if r.Mode == ModeOff || !r.same(now) {
			break
		}
		since = &v.CreatedAt
	}
	return since, nil
}

// SaveRule ghi một phiên bản luật mới.
func (s *Service) SaveRule(ctx context.Context, q *db.Queries, r Rule, by uuid.UUID) (Rule, error) {
	if err := q.LockPolicy(ctx); err != nil {
		return r, err
	}
	rules, err := s.Rules(ctx, q)
	if err != nil {
		return r, err
	}
	i := slices.IndexFunc(rules, func(c Current) bool { return c.RuleID == r.RuleID })
	expected := int32(0)
	if i >= 0 {
		expected = rules[i].Version
	}
	if r.Version != expected {
		return r, ErrStale
	}
	r.Version++
	if err := r.check(); err != nil {
		return r, err
	}
	if r.Mode == ModeEnforce {
		switch {
		case i < 0:
			return r, bad("Luật mới phải bắt đầu ở chế độ theo dõi.")
		case !r.same(rules[i].Rule):
			return r, bad("Đổi điều kiện thì phải chạy thử lại: lưu ở chế độ theo dõi trước.")
		case rules[i].Mode != ModeEnforce && rules[i].Blocker != "":
			return r, bad("Chưa bật khóa máy được. %s", rules[i].Blocker)
		}
	}
	return r, q.InsertRule(ctx, insertParams(r, by))
}

// ErrStale: người khác đã sửa trước, hoặc cầu dao vừa ngắt luật.
var ErrStale = errors.New("đã có phiên bản mới hơn")

// settingsOf đọc cấu hình và luật trong một gói; chưa có gói nào thì lấy mặc định, tự khóa tắt.
func settingsOf(b db.PolicyBundle, err error) (Settings, []Rule, error) {
	if errors.Is(err, pgx.ErrNoRows) {
		rules, err := parseRules(defaultRules)
		var st Settings
		if err == nil {
			err = json.Unmarshal(defaultMonitor, &st.Monitor)
		}
		if err == nil {
			err = st.check(time.Now())
		}
		return st, rules, err
	}
	var out bundle
	if err == nil {
		err = json.Unmarshal(b.Payload, &out)
	}
	return out.Settings, out.Rules, err
}

func (s *Service) Settings(ctx context.Context, q *db.Queries) (int64, Settings, error) {
	b, err := q.LatestBundle(ctx)
	st, _, err := settingsOf(b, err)
	return b.Version, st, err
}

// Publish ký gói mới gồm cấu hình này và mọi luật hiện hành. base là phiên bản người sửa đang xem.
func (s *Service) Publish(ctx context.Context, q *db.Queries, base int64, st Settings, rollout int16, by uuid.UUID) (int64, error) {
	if rollout < 1 || rollout > all {
		return 0, bad("Tỷ lệ phát hành phải từ 1 tới 100.")
	}
	if err := st.check(time.Now()); err != nil {
		return 0, err
	}
	if err := q.LockPolicy(ctx); err != nil {
		return 0, err
	}
	if v, _, err := s.Settings(ctx, q); err != nil {
		return 0, err
	} else if v != base {
		return 0, ErrStale
	}
	rows, err := q.ListCurrentRules(ctx)
	if err != nil {
		return 0, err
	}
	rules := make([]Rule, len(rows))
	for i, r := range rows {
		if err := json.Unmarshal(r.Definition, &rules[i]); err != nil {
			return 0, err
		}
	}
	return s.sign(ctx, q, base, st, rules, rollout, by)
}

func (s *Service) sign(ctx context.Context, q *db.Queries, latest int64, st Settings, rules []Rule, rollout int16, by uuid.UUID) (int64, error) {
	// DB khôi phục từ bản cũ: máy trạm có thể đang giữ số lớn hơn và sẽ bỏ qua gói có số nhỏ.
	held, err := q.MaxPolicyVersion(ctx, latest)
	if err != nil {
		return 0, err
	}
	version := max(latest, held) + 1
	payload, err := chain.Canonical(bundle{Schema: "dlp.policy.v1", Version: version, IssuedAt: chain.Time(time.Now()), Settings: st, Rules: rules})
	if err != nil {
		return 0, bad("Không đóng gói được policy: %v.", err)
	}
	signature, err := s.Signer.Sign(chain.PolicyMessage(payload))
	if err != nil {
		return 0, err
	}
	return version, q.InsertBundle(ctx, db.InsertBundleParams{
		Version: version, Payload: payload, Signature: signature, KeyID: s.Signer.KeyID(), RolloutPct: rollout, CreatedBy: by,
	})
}

// Resign ký lại gói đang phát nếu nó được ký bằng khóa cũ, để thu hồi được khóa cũ. Nội dung giữ nguyên.
func (s *Service) Resign(ctx context.Context) error {
	return store.Tx(ctx, s.Pool, func(q *db.Queries) error {
		if err := q.LockPolicy(ctx); err != nil {
			return err
		}
		latest, err := q.LatestBundle(ctx)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		stable, err := q.StableBundle(ctx)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		version := latest.Version
		again := func(b db.PolicyBundle) error {
			st, rules, err := settingsOf(b, nil)
			if err == nil {
				version, err = s.sign(ctx, q, version, st, rules, b.RolloutPct, System)
			}
			return err
		}
		// Gói 100% trước, gói đang thử sau: máy ngoài nhóm thử vẫn nhận đúng cấu hình cũ của nó.
		if stable.Version != 0 && stable.KeyID != s.Signer.KeyID() {
			if err := again(stable); err != nil {
				return err
			}
		}
		if latest.Version != stable.Version && (version != latest.Version || latest.KeyID != s.Signer.KeyID()) {
			return again(latest)
		}
		return nil
	})
}

// SetRollout mở rộng hoặc dừng phát hành một gói. Máy đã nhận thì giữ, vì agent không quay về bản cũ.
func (s *Service) SetRollout(ctx context.Context, q *db.Queries, version int64, pct int16) error {
	if pct < 0 || pct > all {
		return bad("Tỷ lệ phát hành phải từ 0 tới 100.")
	}
	if err := q.LockPolicy(ctx); err != nil {
		return err
	}
	latest, err := q.LatestBundle(ctx)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if latest.Version != version || version == 0 {
		return ErrStale
	}
	_, err = q.SetRollout(ctx, db.SetRolloutParams{Version: version, RolloutPct: pct})
	return err
}

func (s *Service) published() {
	if s.Published != nil {
		s.Published()
	}
}

// Breaker là cầu dao toàn fleet: luật tự khóa quá nhiều máy trong 10 phút thì hạ xuống observe ở mọi máy.
// Chạy sau mỗi lần có máy tự khóa và mỗi phút một lần, gọi thừa không sao.
func (s *Service) Breaker(ctx context.Context) error {
	tripped := false
	err := store.Tx(ctx, s.Pool, func(q *db.Queries) error {
		if err := q.LockPolicy(ctx); err != nil {
			return err
		}
		runaway, err := q.RunawayRules(ctx)
		if err != nil || len(runaway) == 0 {
			return err
		}
		latest, err := q.LatestBundle(ctx)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil // chưa phát gói nào thì không máy nào tự khóa được
		}
		if err != nil {
			return err
		}
		// Gói 100% gần nhất, không phải gói đang thử ở vài phần trăm máy: báo động không được đẩy cấu hình
		// chưa thử xong ra cả fleet.
		st, rules, err := settingsOf(q.StableBundle(ctx))
		if err != nil {
			return err
		}
		var names []string
		for _, w := range runaway {
			done, err := s.lower(ctx, q, &rules, w.RuleID, w.Version)
			if err != nil {
				return err
			}
			if !done {
				continue
			}
			names = append(names, w.RuleID)
			summary := fmt.Sprintf("Luật %s bản %d tự khóa %d máy trong 10 phút nên đã bị ngắt ở mọi máy.", w.RuleID, w.Version, w.Devices)
			if err := q.InsertFleetAlert(ctx, db.InsertFleetAlertParams{ID: uuid.Must(uuid.NewV7()), Kind: "breaker", Summary: summary}); err != nil {
				return err
			}
			slog.Error("cầu dao ngắt luật", "rule", w.RuleID, "version", w.Version, "devices", w.Devices)
		}
		if len(names) == 0 {
			return nil
		}
		version, err := s.sign(ctx, q, latest.Version, st, rules, all, System)
		if err != nil {
			return err
		}
		tripped = true
		return adminlog.Record(ctx, q, adminlog.Action{
			ActorID: System, Name: "policy.breaker", TargetType: "policy_bundle", TargetID: fmt.Sprint(version),
			Reason: "Cầu dao ngắt luật tự khóa quá nhiều máy: " + strings.Join(names, ", "), SourceIP: netip.IPv6Loopback(),
		})
	})
	if err == nil && tripped {
		s.published()
	}
	return err
}

// lower ghi phiên bản observe của một luật vào DB và vào rules. false nghĩa là bản này đã bị ngắt từ trước,
// các lần khóa đang đếm xảy ra trước lúc đó.
func (s *Service) lower(ctx context.Context, q *db.Queries, rules *[]Rule, id string, version int32) (bool, error) {
	versions, err := q.ListRuleVersions(ctx, id)
	if err != nil {
		return false, err
	}
	at := slices.IndexFunc(versions, func(v db.ListRuleVersionsRow) bool { return v.Version == version && v.Mode == ModeEnforce })
	if at < 0 || slices.ContainsFunc(versions[:at], func(v db.ListRuleVersionsRow) bool { return v.CreatedBy == System }) {
		return false, nil
	}
	i := slices.IndexFunc(*rules, func(r Rule) bool { return r.RuleID == id })
	if i < 0 {
		var r Rule
		if err := json.Unmarshal(versions[at].Definition, &r); err != nil {
			return false, err
		}
		*rules = append(*rules, r)
		i = len(*rules) - 1
	}
	r := &(*rules)[i]
	r.Mode, r.Version = ModeObserve, versions[0].Version+1
	return true, q.InsertRule(ctx, insertParams(*r, System))
}
