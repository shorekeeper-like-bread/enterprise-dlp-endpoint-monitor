-- +goose Up
-- Máy cài lại Windows được vào danh sách chờ dù bản ghi cũ còn đó; chủ xác nhận thì bản ghi cũ mới nghỉ.
-- Vẫn chỉ một máy được giám sát cho mỗi serial, nên có mã cài cũng không chiếm được máy đang chạy.
DROP INDEX devices_serial_live_idx;
CREATE UNIQUE INDEX devices_serial_live_idx ON devices (serial_number) WHERE enroll_state = 'active';
