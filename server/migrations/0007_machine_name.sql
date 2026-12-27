-- +goose Up
-- Tên máy do chủ đặt để dễ phân biệt, và cấu hình phần cứng agent đọc được. Tên trong Windows vẫn giữ ở hostname.
ALTER TABLE devices ADD COLUMN label text NOT NULL DEFAULT '';
ALTER TABLE devices ADD COLUMN hardware jsonb NOT NULL DEFAULT '{}';
-- View chốt danh sách cột lúc tạo nên phải tạo lại; quyền đã cấp vẫn giữ. Nằm trong DO vì sqlc không biết schema scoped.
-- +goose StatementBegin
DO $$ BEGIN
  CREATE OR REPLACE VIEW scoped.devices AS
    SELECT * FROM public.devices WHERE department = ANY (current_setting('dlp.departments')::text[]) WITH CHECK OPTION;
END $$;
-- +goose StatementEnd
