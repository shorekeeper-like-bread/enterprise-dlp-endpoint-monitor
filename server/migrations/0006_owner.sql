-- +goose Up
-- Một chủ duy nhất; người khác chỉ xem được phòng ban chủ cho, trên máy tính chủ cho.

ALTER TABLE users DROP CONSTRAINT users_admin_role_check;
ALTER TABLE users ADD CONSTRAINT users_admin_role_check CHECK (admin_role IN ('owner','viewer','analyst','responder','policy_admin','auditor'));
CREATE UNIQUE INDEX users_one_owner_idx ON users (admin_role) WHERE admin_role = 'owner';
-- Chủ thêm người bằng email; sub của OIDC được gắn vào ở lần đăng nhập đầu.
ALTER TABLE users DROP CONSTRAINT users_check1;
ALTER TABLE users ADD CONSTRAINT users_admin_identity_check CHECK (kind <> 'admin' OR oidc_subject IS NOT NULL OR email IS NOT NULL);
CREATE UNIQUE INDEX users_admin_email_idx ON users (lower(email)) WHERE kind = 'admin';
CREATE UNIQUE INDEX users_employee_code_lower_idx ON users (lower(employee_code)) WHERE kind = 'employee'; -- tài khoản Windows không phân biệt hoa thường
ALTER TABLE users ADD COLUMN scope_departments text[] NOT NULL DEFAULT '{}'; -- phòng ban được xem, bỏ qua với chủ

-- Máy tính được mở giao diện web, mỗi máy gắn với đúng một tài khoản.
CREATE TABLE console_machines (
  id              uuid PRIMARY KEY,
  user_id         uuid NOT NULL REFERENCES users(id),
  name            text NOT NULL,
  code_sha256     bytea UNIQUE,                     -- mã kích hoạt, dùng một lần
  code_expires_at timestamptz,
  token_sha256    bytea UNIQUE,                     -- cookie của trình duyệt đã kích hoạt
  activated_at    timestamptz,
  last_used_at    timestamptz,
  revoked_at      timestamptz,
  created_at      timestamptz NOT NULL DEFAULT now(),
  CHECK ((code_sha256 IS NULL) = (code_expires_at IS NULL)),
  CHECK ((token_sha256 IS NULL) = (activated_at IS NULL))
);
CREATE INDEX console_machines_user_idx ON console_machines (user_id);
GRANT SELECT, INSERT, UPDATE ON console_machines TO dlp_app;

ALTER TABLE enrollment_tokens ADD COLUMN department text;
ALTER TABLE enrollment_tokens ADD COLUMN revoked_at timestamptz;
ALTER TABLE enrollment_tokens ADD COLUMN created_at timestamptz NOT NULL DEFAULT now();

ALTER TABLE devices ADD COLUMN manufacturer text NOT NULL DEFAULT '';
ALTER TABLE devices ADD COLUMN model text NOT NULL DEFAULT '';
ALTER TABLE devices ADD COLUMN logon_account text NOT NULL DEFAULT '';  -- tài khoản Windows đang dùng máy
ALTER TABLE devices ADD COLUMN logon_name text NOT NULL DEFAULT '';
ALTER TABLE devices ADD COLUMN department text;                         -- luôn bằng phòng ban của nhân viên khi đã giao
UPDATE devices d SET department = u.department FROM users u WHERE u.id = d.owner_user_id;
CREATE INDEX devices_department_idx ON devices (department);

-- Người bị giới hạn chạy bằng role dlp_scoped với search_path = scoped, public. Role này không đọc được bảng
-- gốc, chỉ đọc được view đã lọc theo phòng ban, nên truy vấn quên lọc thì báo lỗi chứ không lộ dữ liệu.
-- Không dùng RLS vì COPY vào audit_logs không chạy được trên bảng bật RLS.
-- Thêm cột vào các bảng dưới đây thì phải tạo lại view.
-- +goose StatementBegin
DO $$
DECLARE
  t text;
  mine constant text := 'department = ANY (current_setting(''dlp.departments'')::text[])';
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'dlp_scoped') THEN CREATE ROLE dlp_scoped NOLOGIN; END IF;
  IF NOT EXISTS (SELECT FROM pg_auth_members WHERE roleid = 'dlp_scoped'::regrole AND member = 'dlp_app'::regrole) THEN
    GRANT dlp_scoped TO dlp_app WITH INHERIT FALSE, SET TRUE;
  END IF;
  CREATE SCHEMA scoped;
  GRANT USAGE ON SCHEMA scoped TO dlp_scoped;
  EXECUTE 'CREATE VIEW scoped.devices AS SELECT * FROM public.devices WHERE ' || mine || ' WITH CHECK OPTION';
  EXECUTE 'CREATE VIEW scoped.users AS SELECT * FROM public.users WHERE kind <> ''employee'' OR ' || mine;
  FOREACH t IN ARRAY ARRAY['device_certificates','audit_chain_heads','audit_batches','audit_logs','audit_gaps','live_telemetry',
                           'incidents','lock_commands','recovery_code_issues'] LOOP
    EXECUTE format('CREATE VIEW scoped.%I AS SELECT * FROM public.%I WHERE device_id = ANY (ARRAY(SELECT id FROM public.devices WHERE %s)) WITH CHECK OPTION', t, t, mine);
  END LOOP;
  CREATE VIEW scoped.incident_notes AS SELECT * FROM public.incident_notes WHERE incident_id IN (SELECT id FROM scoped.incidents) WITH CHECK OPTION;
  GRANT SELECT ON ALL TABLES IN SCHEMA scoped TO dlp_scoped;
  GRANT UPDATE ON scoped.devices, scoped.device_certificates, scoped.incidents, scoped.lock_commands TO dlp_scoped;
  GRANT INSERT ON scoped.lock_commands, scoped.recovery_code_issues, scoped.incident_notes TO dlp_scoped;
END $$;
-- +goose StatementEnd
GRANT SELECT, INSERT ON lock_approvals TO dlp_scoped;
GRANT SELECT ON chain_anchors TO dlp_scoped;
GRANT INSERT, SELECT (id, row_hash) ON admin_actions TO dlp_scoped;
GRANT DELETE, SELECT (token_sha256) ON admin_sessions TO dlp_scoped;
