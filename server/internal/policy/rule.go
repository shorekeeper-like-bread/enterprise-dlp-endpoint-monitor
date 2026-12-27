package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	ModeOff     = "off"
	ModeObserve = "observe"
	ModeEnforce = "enforce"

	maxException = 90 * 24 * time.Hour
)

// Rule là một luật chấm điểm. Agent (Rust, crate core) mới là nơi chạy luật; ở đây chỉ kiểm cấu trúc
// để không ký ra một gói mà cả fleet từ chối.
type Rule struct {
	RuleID         string          `json:"rule_id"`
	Version        int32           `json:"version"`
	Mode           string          `json:"mode"`
	On             []string        `json:"on"`
	When           json.RawMessage `json:"when,omitempty"`
	Unless         json.RawMessage `json:"unless,omitempty"`
	Base           int             `json:"base"`
	ConfirmedExfil bool            `json:"confirmed_exfil"`
	Message        string          `json:"message"`
}

type Category struct {
	Name        string   `json:"name"`
	DetailLevel string   `json:"detail_level,omitempty"`
	Hosts       []string `json:"hosts"`
}

// Monitor là danh sách phần mềm, thư mục và trang web mà agent đối chiếu.
type Monitor struct {
	GitRemotesAllow      []string   `json:"git_remotes_allow"`
	TransferHostsAllow   []string   `json:"transfer_hosts_allow"`
	Workspaces           []string   `json:"workspaces"`
	ProtectedRootCommits []string   `json:"protected_root_commits"`
	USBAllowSerials      []string   `json:"usb_allow_serials"`
	ManagedBrowsers      []string   `json:"managed_browsers"`
	OtherBrowsers        []string   `json:"other_browsers"`
	PrivateApps          []string   `json:"private_apps"`
	ExfilApps            []string   `json:"exfil_apps"`
	RemoteTools          []string   `json:"remote_tools"`
	SyncSoftware         []string   `json:"sync_software"`
	WebCategories        []Category `json:"web_categories"`
}

type AutoLock struct {
	AutoLock bool `json:"auto_lock"`
	AutoHard bool `json:"auto_hard"`
}

type Isolation struct {
	Message       string   `json:"message"`
	Contact       string   `json:"contact"`
	InternalCIDRs []string `json:"internal_cidrs"`
	ServerIPs     []string `json:"server_ips"`
}

// Exception nới một danh sách trong thời gian có hạn; agent tự bỏ khi hết hạn, kể cả lúc mất mạng.
type Exception struct {
	List      string    `json:"list"`
	Value     string    `json:"value"`
	Reason    string    `json:"reason"`
	ExpiresAt time.Time `json:"expires_at"`
}

type Settings struct {
	Monitor    Monitor     `json:"monitor"`
	AutoLock   AutoLock    `json:"auto_lock"`
	Isolation  Isolation   `json:"isolation"`
	Exceptions []Exception `json:"exceptions"`
}

type bundle struct {
	Schema   string `json:"schema"`
	Version  int64  `json:"version"`
	IssuedAt string `json:"issued_at"`
	Settings
	Rules []Rule `json:"rules"`
}

// Invalid là lỗi do người nhập, hiện nguyên văn trên dashboard.
type Invalid string

func (e Invalid) Error() string { return string(e) }

func bad(format string, a ...any) error { return Invalid(fmt.Sprintf(format, a...)) }

// serverRules là luật server tự chấm, không gửi cho máy trạm.
var serverRules = []string{"R-OPS-02", "R-OPS-03"}

var (
	ruleID    = regexp.MustCompile(`^R-[A-Z]{2,8}-[0-9]{2,3}$`)
	eventType = regexp.MustCompile(`^[a-z]+(\.[a-z_]+)+$`)
	fieldName = regexp.MustCompile(`^[a-z_]+(\.[a-z_]+)*$`)
	commitID  = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)

	ruleLists      = []string{"usb_allow_serials", "remote_tools", "sync_software", "git_remotes_allow"}
	exceptionLists = []string{"usb_allow_serials", "git_remotes_allow", "transfer_hosts_allow"}
)

func strict(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("thừa dữ liệu")
	}
	return nil
}

func (r Rule) check() error {
	switch {
	case !ruleID.MatchString(r.RuleID) || slices.Contains(serverRules, r.RuleID):
		return bad("Mã luật phải có dạng R-NHOM-01 và khác R-OPS-02, R-OPS-03.")
	case !slices.Contains([]string{ModeOff, ModeObserve, ModeEnforce}, r.Mode):
		return bad("%s: chế độ phải là off, observe hoặc enforce.", r.RuleID)
	case len(r.On) == 0 || len(r.On) > 20 || slices.ContainsFunc(r.On, func(t string) bool { return !eventType.MatchString(t) }):
		return bad("%s: \"on\" phải có từ 1 tới 20 loại sự kiện.", r.RuleID)
	case r.Base < 1 || r.Base > 100:
		return bad("%s: điểm phải từ 1 tới 100.", r.RuleID)
	case !text(r.Message, 5, 300):
		return bad("%s: mô tả phải dài từ 5 tới 300 ký tự.", r.RuleID)
	}
	for name, w := range map[string]json.RawMessage{"when": r.When, "unless": r.Unless} {
		if len(w) > 0 {
			if err := checkWhen(w, 0); err != nil {
				return bad("%s, %s: %v.", r.RuleID, name, err)
			}
		}
	}
	return nil
}

// checkWhen khớp enum When trong endpoint-agent/crates/core/src/rules.rs.
func checkWhen(raw json.RawMessage, depth int) error {
	if depth >= 8 {
		return errors.New("điều kiện lồng quá sâu")
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return errors.New("điều kiện phải là một object")
	}
	str := func(k string) (s string, ok bool) { return s, json.Unmarshal(m[k], &s) == nil }
	for _, k := range []string{"all", "any"} {
		if m[k] == nil {
			continue
		}
		var list []json.RawMessage
		if err := json.Unmarshal(m[k], &list); err != nil || len(m) != 1 || len(list) == 0 || len(list) > 20 {
			return fmt.Errorf("%q phải đứng một mình và có từ 1 tới 20 điều kiện", k)
		}
		for _, w := range list {
			if err := checkWhen(w, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	if m["count"] != nil {
		var c struct {
			Count   int    `json:"count"`
			WithinS int    `json:"within_s"`
			GroupBy string `json:"group_by"`
		}
		if strict(raw, &c) != nil || c.Count < 1 || c.Count > 1000 || c.WithinS < 1 || c.WithinS > 3600 || !fieldName.MatchString(c.GroupBy) {
			return errors.New("đếm cần count 1–1000, within_s 1–3600 và group_by")
		}
		return nil
	}
	if f, ok := str("field"); !ok || !fieldName.MatchString(f) || len(m) != 2 {
		return errors.New("mỗi điều kiện cần field và đúng một phép so")
	}
	for op, v := range m {
		ok := true
		switch op {
		case "field":
		case "eq":
			ok = v[0] != '{' && v[0] != '['
		case "gte":
			var n int64
			ok = json.Unmarshal(v, &n) == nil
		case "exists":
			var b bool
			ok = json.Unmarshal(v, &b) == nil
		case "contains":
			s, is := str(op)
			ok = is && s != ""
		case "in_list", "contains_list":
			s, is := str(op)
			ok = is && slices.Contains(ruleLists, s)
		default:
			return fmt.Errorf("không có phép so %q", op)
		}
		if !ok {
			return fmt.Errorf("giá trị của %q không hợp lệ", op)
		}
	}
	return nil
}

// same cho biết hai phiên bản bắt cùng một thứ; chế độ và lời mô tả không tính.
func (r Rule) same(o Rule) bool {
	return r.Base == o.Base && r.ConfirmedExfil == o.ConfirmedExfil && slices.Equal(r.On, o.On) &&
		equalJSON(r.When, o.When) && equalJSON(r.Unless, o.Unless)
}

func equalJSON(a, b json.RawMessage) bool {
	norm := func(raw json.RawMessage) string {
		var v any
		_ = json.Unmarshal(raw, &v)
		out, _ := json.Marshal(v)
		return string(out)
	}
	return norm(a) == norm(b)
}

func text(s string, lo, hi int) bool {
	n := utf8.RuneCountInString(strings.TrimSpace(s))
	return n >= lo && n <= hi && !strings.ContainsRune(s, 0)
}

func (s *Settings) check(now time.Time) error {
	m := &s.Monitor
	for name, l := range map[string]*[]string{
		"git_remotes_allow": &m.GitRemotesAllow, "transfer_hosts_allow": &m.TransferHostsAllow, "workspaces": &m.Workspaces,
		"protected_root_commits": &m.ProtectedRootCommits, "usb_allow_serials": &m.USBAllowSerials, "managed_browsers": &m.ManagedBrowsers,
		"other_browsers": &m.OtherBrowsers, "private_apps": &m.PrivateApps, "exfil_apps": &m.ExfilApps, "remote_tools": &m.RemoteTools,
		"sync_software": &m.SyncSoftware, "internal_cidrs": &s.Isolation.InternalCIDRs, "server_ips": &s.Isolation.ServerIPs,
	} {
		if *l == nil {
			*l = []string{}
		}
		if len(*l) > 5000 || slices.ContainsFunc(*l, func(v string) bool { return !text(v, 1, 300) }) {
			return bad("Danh sách %s có mục trống, quá dài hoặc quá 5.000 mục.", name)
		}
	}
	if i := slices.IndexFunc(m.ProtectedRootCommits, func(c string) bool { return !commitID.MatchString(c) }); i >= 0 {
		return bad("%q không phải mã commit đầy đủ.", m.ProtectedRootCommits[i])
	}
	if m.WebCategories == nil {
		m.WebCategories = []Category{}
	}
	for _, c := range m.WebCategories {
		if !text(c.Name, 1, 50) || !slices.Contains([]string{"", "full_path", "host_only", "category_only"}, c.DetailLevel) ||
			slices.ContainsFunc(c.Hosts, func(h string) bool { return !text(h, 3, 253) }) {
			return bad("Nhóm trang web %q không hợp lệ.", c.Name)
		}
	}
	for _, c := range s.Isolation.InternalCIDRs {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			return bad("%q không phải dải mạng dạng 10.0.0.0/8.", c)
		}
		if p.Bits() < 7 || p.Addr().Is4() && p.Bits() < 8 {
			return bad("Dải %s quá rộng: khóa mềm sẽ không chặn được gì.", c)
		}
	}
	for _, a := range s.Isolation.ServerIPs {
		if _, err := netip.ParseAddr(a); err != nil {
			return bad("%q không phải địa chỉ IP.", a)
		}
	}
	if !text(s.Isolation.Message, 0, 300) || !text(s.Isolation.Contact, 0, 200) {
		return bad("Lời nhắn hoặc liên hệ trên màn hình khóa quá dài.")
	}
	if s.AutoLock.AutoHard && !s.AutoLock.AutoLock {
		return bad("Muốn tự cô lập thì phải bật tự khóa trước.")
	}
	if s.AutoLock.AutoLock && !text(s.Isolation.Contact, 3, 200) {
		return bad("Cần số liên hệ trên màn hình khóa trước khi bật tự khóa.")
	}
	live := []Exception{}
	for _, e := range s.Exceptions {
		if !e.ExpiresAt.After(now) {
			continue
		}
		e.ExpiresAt = e.ExpiresAt.UTC().Truncate(time.Second)
		switch {
		case !slices.Contains(exceptionLists, e.List) || !text(e.Value, 1, 300):
			return bad("Ngoại lệ %q không hợp lệ.", e.Value)
		case !text(e.Reason, 10, 1000):
			return bad("Ngoại lệ %s cần lý do từ 10 ký tự.", e.Value)
		case e.ExpiresAt.After(now.Add(maxException)):
			return bad("Ngoại lệ %s phải hết hạn trong vòng 90 ngày.", e.Value)
		}
		live = append(live, e)
	}
	s.Exceptions = live
	return nil
}
