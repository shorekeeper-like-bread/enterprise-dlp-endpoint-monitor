-- +goose Up
-- Chủ bật "Cho phép gỡ" cho từng máy; quá giờ này thì tự chặn lại, để quên tắt cũng không sao.
ALTER TABLE devices ADD COLUMN removable_until timestamptz;
-- View chốt danh sách cột lúc tạo nên phải tạo lại, như ở 0007.
-- +goose StatementBegin
DO $$ BEGIN
  CREATE OR REPLACE VIEW scoped.devices AS
    SELECT * FROM public.devices WHERE department = ANY (current_setting('dlp.departments')::text[]) WITH CHECK OPTION;
END $$;
-- +goose StatementEnd
