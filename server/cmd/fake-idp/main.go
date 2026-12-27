// fake-idp là IdP cho máy thử (`dev.py lab`): ai mở cũng đăng nhập được với vai trò tùy chọn. In URL ra stdout rồi chạy tới khi bị dừng.
package main

import (
	"fmt"

	"congty.vn/dlp/server/internal/oidctest"
)

func main() {
	idp := oidctest.New()
	for _, r := range []string{"viewer", "analyst", "responder", "responder2", "policy_admin", "auditor"} {
		idp.Accounts = append(idp.Accounts, oidctest.Account{Subject: r, Name: r})
	}
	fmt.Println(idp.URL)
	select {}
}
