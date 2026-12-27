-- +goose Up
-- Server tự kiểm nhật ký mỗi ngày: `tamper` là thấy chỗ không khớp, `verify` là không kiểm được. Để riêng hai loại vì
-- mỗi loại chỉ có một báo động đang chờ: lỗi vặt chưa ai xem không được che mất báo động log bị sửa.
ALTER TABLE fleet_alerts DROP CONSTRAINT fleet_alerts_kind_check;
ALTER TABLE fleet_alerts ADD CONSTRAINT fleet_alerts_kind_check CHECK (kind IN ('breaker', 'anchor', 'outage', 'partition', 'probing', 'backup', 'tamper', 'verify'));
