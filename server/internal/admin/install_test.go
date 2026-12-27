//go:build windows

package admin

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// Chính file test này đóng vai msiexec.exe, fltmc.exe và sc.exe, nên chạy script mà không cài gì lên máy.
func TestMain(m *testing.M) {
	switch strings.ToLower(filepath.Base(os.Args[0])) {
	case "msiexec.exe":
		_ = os.WriteFile(os.Getenv("DLP_TEST_ARGS"), []byte(strings.Join(os.Args[1:], "\n")), 0o600)
		if os.Getenv("DLP_TEST_FAIL") != "" {
			os.Exit(1603)
		}
		os.Exit(0)
	case "fltmc.exe":
		os.Exit(len(os.Getenv("DLP_TEST_USER")))
	case "sc.exe":
		os.Stdout.WriteString("STATE : 4 RUNNING\r\n")
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestInstallScript(t *testing.T) {
	root, self := t.TempDir(), must(os.Executable())(t)
	system := filepath.Join(root, "System32")
	folder := filepath.Join(root, "Cài đặt (máy mới) & 100%")
	for _, d := range []string{system, folder} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, exe := range []string{"msiexec.exe", "fltmc.exe", "sc.exe"} {
		if err := os.Link(self, filepath.Join(system, exe)); err != nil {
			raw := must(os.ReadFile(self))(t)
			if err := os.WriteFile(filepath.Join(system, exe), raw, 0o700); err != nil {
				t.Fatal(err)
			}
		}
	}
	real := filepath.Join(os.Getenv("SystemRoot"), "System32")
	if err := os.WriteFile(filepath.Join(system, "find.exe"), must(os.ReadFile(filepath.Join(real, "find.exe")))(t), 0o700); err != nil {
		t.Fatal(err)
	}
	s := &Server{install: `SERVER_ADDR=dlp.congty.vn:8443 CA_PINS="aa,bb" BROWSER_EXTENSION="abc;https://x/y?a=1&b=%20c"`}
	script, args := filepath.Join(folder, "cai-dat.cmd"), filepath.Join(root, "args")
	if err := os.WriteFile(script, []byte(s.installScript("tok-EN_1")), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(env ...string) (string, int) {
		t.Helper()
		_ = os.Remove(args)
		c := exec.Command(filepath.Join(real, "cmd.exe"))
		c.SysProcAttr = &syscall.SysProcAttr{CmdLine: `cmd.exe /d /s /c ""` + script + `" /quiet"`} // cùng cách file tự mở lại khi đã có quyền quản trị
		c.Dir = folder
		c.Env = append(os.Environ(), append(env, "SystemRoot="+root, "DLP_TEST_ARGS="+args, "PATH="+real)...)
		out, err := c.CombinedOutput()
		if _, exit := err.(*exec.ExitError); err != nil && !exit {
			t.Fatal(err)
		}
		return string(out), c.ProcessState.ExitCode()
	}

	if out, code := run(); code != 1 || !strings.Contains(out, "Không thấy dlp-agent.msi") {
		t.Errorf("thiếu file msi: %d %s", code, out)
	}
	msi := filepath.Join(folder, "dlp-agent.msi")
	if err := os.WriteFile(msi, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, code := run("DLP_TEST_USER=x"); code != 1 || !strings.Contains(out, "quyền quản trị") {
		t.Errorf("không có quyền quản trị: %d %s", code, out)
	}
	if _, err := os.Stat(args); err == nil {
		t.Error("chưa có quyền quản trị mà đã gọi msiexec")
	}
	if out, code := run(); code != 0 || !strings.Contains(out, "Đã cài xong") {
		t.Errorf("cài: %d %s", code, out)
	}
	got := strings.Split(string(must(os.ReadFile(args))(t)), "\n")
	for _, want := range []string{"/i", msi, "/qn", "SERVER_ADDR=dlp.congty.vn:8443", "CA_PINS=aa,bb", "BROWSER_EXTENSION=abc;https://x/y?a=1&b=%20c", "ENROLL_TOKEN=tok-EN_1"} {
		if !slices.Contains(got, want) {
			t.Errorf("msiexec thiếu %q: %q", want, got)
		}
	}
	if out, code := run("DLP_TEST_FAIL=1"); code != 1603 || !strings.Contains(out, "không thành công, mã lỗi 1603") {
		t.Errorf("cài lỗi: %d %s", code, out)
	}
}

func must[T any](v T, err error) func(*testing.T) T {
	return func(t *testing.T) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}
