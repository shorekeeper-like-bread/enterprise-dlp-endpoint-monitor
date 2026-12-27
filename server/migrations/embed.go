// Package migrations nhúng các file SQL để dlpctl chạy được mà không cần repo.
package migrations

import "embed"

//go:embed *.sql
var FS embed.FS
