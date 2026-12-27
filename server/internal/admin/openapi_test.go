package admin

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Dashboard sinh kiểu TypeScript từ file này nên nó phải khớp route thật.
func TestOpenAPIMatchesRoutes(t *testing.T) {
	raw, err := os.ReadFile("../../../shared-proto/openapi/admin.yaml")
	if err != nil {
		t.Fatal(err)
	}
	pathLine, methodLine, rolesLine := regexp.MustCompile(`^  (/\S*):$`), regexp.MustCompile(`^    (get|post|patch|delete):$`), regexp.MustCompile(`^      x-roles: \[(.*)\]$`)
	documented, stepUp, path, current := map[string]string{}, map[string]bool{}, "", ""
	for line := range strings.Lines(strings.ReplaceAll(string(raw), "\r", "")) {
		line = strings.TrimSuffix(line, "\n")
		if m := pathLine.FindStringSubmatch(line); m != nil {
			path = m[1]
		} else if m := methodLine.FindStringSubmatch(line); m != nil {
			current = strings.ToUpper(m[1]) + " /api/v1" + path
			documented[current] = "viewer, analyst, responder, policy_admin, auditor"
		} else if m := rolesLine.FindStringSubmatch(line); m != nil {
			documented[current] = m[1]
		} else if line == "      x-step-up: true" {
			stepUp[current] = true
		}
	}
	routes := (&Server{}).routes()
	for pattern, rt := range routes {
		want := slices.Sorted(slices.Values(rt.roles))
		got := slices.Sorted(slices.Values(strings.Split(documented[pattern], ", ")))
		if !slices.Equal(want, got) || stepUp[pattern] != rt.stepUp {
			t.Errorf("%s: tài liệu ghi %v (step-up %v), code dùng %v (%v)", pattern, got, stepUp[pattern], want, rt.stepUp)
		}
	}
	if len(documented) != len(routes) {
		t.Errorf("tài liệu có %d route, code có %d", len(documented), len(routes))
	}
}

func TestLocalPath(t *testing.T) {
	for in, want := range map[string]string{
		"/devices?q=a": "/devices?q=a", "": "/", "//evil.example": "/", "https://evil.example": "/", `/\evil.example`: "/", "/\r\nX: y": "/", "javascript:alert(1)": "/",
	} {
		if got := localPath(in); got != want {
			t.Errorf("localPath(%q) = %q", in, got)
		}
	}
}
