package admin

import (
	_ "embed"
	"strings"
)

//go:embed install.cmd
var installCmd string

// installCommand là lệnh cài một dòng, dùng cho GPO, Intune.
func (s *Server) installCommand(token string) string {
	return "msiexec /i dlp-agent.msi /qn " + s.install + " ENROLL_TOKEN=" + token
}

// installScript là file .cmd bấm đúp để cài. cmd.exe chỉ đọc nhãn đúng khi xuống dòng kiểu Windows, và dấu % phải viết đôi.
func (s *Server) installScript(token string) string {
	properties := strings.ReplaceAll(s.install+" ENROLL_TOKEN="+token, "%", "%%")
	script := strings.Replace(strings.ReplaceAll(installCmd, "\r\n", "\n"), "{{.}}", properties, 1)
	return strings.ReplaceAll(script, "\n", "\r\n")
}
