package enroll

import (
	"context"
	"errors"

	"github.com/google/uuid"

	"congty.vn/dlp/server/internal/store/db"
)

// ErrStillOnline: máy cài lại thì bản cũ phải im. Bản cũ còn chạy tức là hai máy khác nhau, hoặc có kẻ khai serial của máy khác.
var ErrStillOnline = errors.New("bản ghi cũ cùng serial vẫn đang gửi tín hiệu")

// Replace cho nghỉ các bản ghi cũ cùng serial với một máy đang chờ, gọi ngay trước khi kích hoạt máy đó.
// Máy không ở trạng thái chờ thì không làm gì.
func Replace(ctx context.Context, q *db.Queries, id uuid.UUID) ([]db.ListReplacedRow, error) {
	old, err := q.ListReplaced(ctx, id)
	if err != nil {
		return nil, err
	}
	for _, d := range old {
		if d.Online {
			return nil, ErrStillOnline
		}
		if _, err := q.CloseDevice(ctx, db.CloseDeviceParams{ID: d.ID, NewState: "retired"}); err != nil {
			return nil, err
		}
		if err := q.RevokeCertificates(ctx, d.ID); err != nil {
			return nil, err
		}
	}
	return old, nil
}
