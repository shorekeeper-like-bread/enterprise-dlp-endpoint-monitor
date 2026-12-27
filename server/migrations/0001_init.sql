-- +goose Up
-- PostgreSQL 17+. UUIDv7 do ứng dụng sinh. Khác biệt so với đặc tả: docs/DEVIATIONS.md.
CREATE EXTENSION IF NOT EXISTS pg_trgm;

CREATE TABLE users (
  id             uuid PRIMARY KEY,
  kind           text NOT NULL CHECK (kind IN ('employee','admin')),
  oidc_subject   text UNIQUE,                       -- bắt buộc với admin
  employee_code  text UNIQUE,
  display_name   text NOT NULL,
  email          text,
  department     text,
  admin_role     text CHECK (admin_role IN ('viewer','analyst','responder','policy_admin','auditor')),
  status         text NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled')),
  notice_ack_at  timestamptz,                       -- thời điểm nhân viên xác nhận thông báo giám sát
  created_at     timestamptz NOT NULL DEFAULT now(),
  CHECK ((kind = 'admin') = (admin_role IS NOT NULL)),
  CHECK (kind <> 'admin' OR oidc_subject IS NOT NULL)
);

CREATE TABLE devices (
  id                       uuid PRIMARY KEY,
  hostname                 text NOT NULL,
  serial_number            text NOT NULL,
  owner_user_id            uuid REFERENCES users(id),
  os_platform              text NOT NULL CHECK (os_platform IN ('windows','linux','macos')),
  os_version               text NOT NULL,
  agent_version            text NOT NULL,
  capabilities             text[] NOT NULL DEFAULT '{}',
  internal_ip              inet,
  enroll_state             text NOT NULL DEFAULT 'pending'
                           CHECK (enroll_state IN ('pending','active','revoked','retired')),
  last_seen_at             timestamptz,             -- online = last_seen_at trong 45 giây gần nhất
  lock_state               text NOT NULL DEFAULT 'UNLOCKED'
                           CHECK (lock_state IN ('UNLOCKED','SOFT_LOCKED','HARD_ISOLATED')),
  lock_id                  uuid,
  risk_score               smallint NOT NULL DEFAULT 0 CHECK (risk_score BETWEEN 0 AND 100),
  policy_version           bigint NOT NULL DEFAULT 0,
  next_command_seq         bigint NOT NULL DEFAULT 1,
  last_applied_command_seq bigint NOT NULL DEFAULT 0,
  created_at               timestamptz NOT NULL DEFAULT now(),
  CHECK ((lock_state = 'UNLOCKED') = (lock_id IS NULL))
);
-- Máy cài lại phải được admin cho nghỉ (retired) trước, token không chiếm được máy đang chạy.
CREATE UNIQUE INDEX devices_serial_live_idx ON devices (serial_number) WHERE enroll_state <> 'retired';
CREATE INDEX devices_owner_idx ON devices (owner_user_id);
CREATE INDEX devices_last_seen_idx ON devices (last_seen_at);

CREATE TABLE device_certificates (
  serial_hex   text PRIMARY KEY,
  device_id    uuid NOT NULL REFERENCES devices(id),
  spki_sha256  bytea NOT NULL CHECK (octet_length(spki_sha256) = 32),
  spki_der     bytea NOT NULL,                       -- cần để kiểm lại chữ ký batch cũ
  not_after    timestamptz NOT NULL,
  revoked_at   timestamptz
);
CREATE INDEX device_certificates_device_idx ON device_certificates (device_id);

CREATE TABLE enrollment_tokens (
  id               uuid PRIMARY KEY,
  token_sha256     bytea NOT NULL UNIQUE,           -- chỉ lưu hash, token hiện đúng 1 lần
  max_uses         int NOT NULL DEFAULT 1 CHECK (max_uses > 0),
  used_count       int NOT NULL DEFAULT 0,
  expected_serial  text,
  owner_user_id    uuid REFERENCES users(id),       -- có và đã nhận thông báo thì máy active ngay
  require_approval boolean NOT NULL DEFAULT false,
  expires_at       timestamptz NOT NULL,
  created_by       uuid NOT NULL REFERENCES users(id),
  CHECK (used_count <= max_uses),
  CHECK (max_uses = 1 OR require_approval)          -- token dùng nhiều lần phải qua hàng chờ duyệt
);

-- Khóa hàng này (FOR UPDATE) khi nhận batch: vừa chống trùng, vừa giữ thứ tự chuỗi hash.
CREATE TABLE audit_chain_heads (
  device_id  uuid NOT NULL REFERENCES devices(id),
  stream     text NOT NULL CHECK (stream IN ('SECURITY','WEB')),
  last_seq   bigint NOT NULL DEFAULT 0,
  head_hash  bytea NOT NULL CHECK (octet_length(head_hash) = 32),
  broken_at  timestamptz,
  PRIMARY KEY (device_id, stream)
);

CREATE TABLE audit_batches (
  id          uuid PRIMARY KEY,
  device_id   uuid NOT NULL REFERENCES devices(id),
  stream      text NOT NULL CHECK (stream IN ('SECURITY','WEB')),
  first_seq   bigint NOT NULL,
  last_seq    bigint NOT NULL,
  head_hash   bytea NOT NULL CHECK (octet_length(head_hash) = 32),
  signature   bytea NOT NULL,
  key_id      text NOT NULL,
  received_at timestamptz NOT NULL DEFAULT now(),
  CHECK (last_seq >= first_seq)
);
CREATE INDEX audit_batches_device_seq_idx ON audit_batches (device_id, stream, first_seq);

-- Hai chuỗi log độc lập: SECURITY (lưu 180 ngày) và WEB (lưu 90 ngày, quyền xem hẹp hơn).
CREATE TABLE audit_logs (
  stream         text NOT NULL,                     -- khóa phân vùng cấp 1
  received_at    timestamptz NOT NULL,              -- giờ server, khóa phân vùng cấp 2
  device_id      uuid NOT NULL,
  seq            bigint NOT NULL,
  event_id       uuid NOT NULL,
  batch_id       uuid NOT NULL,
  user_id        uuid,
  occurred_at    timestamptz NOT NULL,              -- giờ máy trạm, có thể sai
  event_type     text NOT NULL,
  category       text NOT NULL CHECK (category IN
                 ('GIT','FILE','USB','WEB_UPLOAD','NETWORK','CLIPBOARD','PROCESS','LOCK_ACTION','AGENT',
                  'SYSTEM_CHANGE','WEB_ACCESS')),
  severity       smallint NOT NULL CHECK (severity BETWEEN 0 AND 3), -- 0 Info,1 Warning,2 High,3 Critical
  risk_score     smallint NOT NULL DEFAULT 0 CHECK (risk_score BETWEEN 0 AND 100),
  rule_ids       text[] NOT NULL DEFAULT '{}',
  incident_id    uuid,
  search_text    text NOT NULL DEFAULT '',          -- tên file, remote, domain, tiến trình; đã redact
  details        jsonb NOT NULL,                    -- để truy vấn
  payload_raw    bytea NOT NULL,                    -- đúng các byte agent đã hash; dùng để kiểm chuỗi
  prev_hash      bytea NOT NULL CHECK (octet_length(prev_hash) = 32),
  event_hash     bytea NOT NULL CHECK (octet_length(event_hash) = 32),
  PRIMARY KEY (stream, received_at, device_id, seq),
  CHECK ((stream = 'WEB') = (category = 'WEB_ACCESS'))
) PARTITION BY LIST (stream);

CREATE TABLE audit_logs_security PARTITION OF audit_logs FOR VALUES IN ('SECURITY')
  PARTITION BY RANGE (received_at);
CREATE TABLE audit_logs_web PARTITION OF audit_logs FOR VALUES IN ('WEB')
  PARTITION BY RANGE (received_at);

CREATE INDEX audit_logs_device_time_idx ON audit_logs (device_id, received_at DESC);
CREATE INDEX audit_logs_user_time_idx   ON audit_logs (user_id, received_at DESC);
CREATE INDEX audit_logs_risky_idx       ON audit_logs (received_at DESC) WHERE severity >= 2;
CREATE INDEX audit_logs_incident_idx    ON audit_logs (incident_id) WHERE incident_id IS NOT NULL;
CREATE INDEX audit_logs_category_idx    ON audit_logs (category, received_at DESC);
CREATE INDEX audit_logs_search_idx      ON audit_logs USING gin (search_text gin_trgm_ops);

-- Ảnh chụp mới nhất, 1 dòng/máy, ghi đè. UNLOGGED vì mất cũng tự có lại sau 1 nhịp heartbeat.
CREATE UNLOGGED TABLE live_telemetry (
  device_id     uuid PRIMARY KEY,
  observed_at   timestamptz NOT NULL,
  foreground    jsonb NOT NULL,
  top_processes jsonb NOT NULL,
  health        jsonb NOT NULL
) WITH (fillfactor = 70);

CREATE TABLE dlp_rules (
  rule_id      text NOT NULL,
  version      int  NOT NULL,
  mode         text NOT NULL CHECK (mode IN ('off','observe','enforce')),
  definition   jsonb NOT NULL,
  created_by   uuid NOT NULL REFERENCES users(id),
  created_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (rule_id, version)
);

CREATE TABLE policy_bundles (                       -- gói luật + whitelist đã ký, agent tải về
  version     bigint PRIMARY KEY,
  payload     bytea NOT NULL,
  signature   bytea NOT NULL,
  key_id      text NOT NULL,
  rollout_pct smallint NOT NULL DEFAULT 5 CHECK (rollout_pct BETWEEN 0 AND 100),
  created_by  uuid NOT NULL REFERENCES users(id),
  created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE incidents (
  id          uuid PRIMARY KEY,
  device_id   uuid NOT NULL REFERENCES devices(id),
  opened_at   timestamptz NOT NULL DEFAULT now(),
  max_score   smallint NOT NULL,
  rule_ids    text[] NOT NULL DEFAULT '{}',
  summary     text NOT NULL DEFAULT '',
  status      text NOT NULL DEFAULT 'open'
              CHECK (status IN ('open','investigating','confirmed','false_positive','closed')),
  assignee_id uuid REFERENCES users(id),
  resolution  text
);
CREATE INDEX incidents_open_idx ON incidents (opened_at DESC) WHERE status IN ('open','investigating');

CREATE TABLE lock_commands (
  id              uuid PRIMARY KEY,
  device_id       uuid NOT NULL REFERENCES devices(id),
  command_seq     bigint NOT NULL,                  -- tăng dần theo máy, chống phát lại
  action          text NOT NULL CHECK (action IN ('SOFT_LOCK','HARD_ISOLATE','UNLOCK')),
  lock_id         uuid NOT NULL,                    -- UNLOCK mang lock_id của lần khóa cần mở
  origin          text NOT NULL CHECK (origin IN ('admin','server_rule','agent_local')),
  requested_by    uuid REFERENCES users(id),
  incident_id     uuid REFERENCES incidents(id),
  reason          text NOT NULL CHECK (char_length(btrim(reason)) >= 10),
  state           text NOT NULL DEFAULT 'PENDING' CHECK (state IN
                  ('PENDING','DELIVERED','APPLIED','PARTIAL','FAILED','EXPIRED','CANCELLED','SUPERSEDED')),
  signed_payload  bytea,                            -- NULL khi agent tự khóa cục bộ
  signature       bytea,
  key_id          text,
  created_at      timestamptz NOT NULL DEFAULT now(),
  expires_at      timestamptz NOT NULL,
  delivered_at    timestamptz,
  acked_at        timestamptz,
  ack             jsonb,
  idempotency_key text UNIQUE,
  UNIQUE (device_id, command_seq),
  CHECK (origin <> 'admin' OR requested_by IS NOT NULL),
  CHECK (origin = 'agent_local' OR (signed_payload IS NOT NULL AND signature IS NOT NULL AND key_id IS NOT NULL))
);
CREATE INDEX lock_commands_pending_idx ON lock_commands (device_id, command_seq)
  WHERE state IN ('PENDING','DELIVERED');

CREATE TABLE recovery_code_issues (                 -- không lưu mã, chỉ lưu việc đã cấp
  id               uuid PRIMARY KEY,
  device_id        uuid NOT NULL REFERENCES devices(id),
  challenge_sha256 bytea NOT NULL,
  issued_by        uuid NOT NULL REFERENCES users(id),
  reason           text NOT NULL CHECK (char_length(btrim(reason)) >= 10),
  issued_at        timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE admin_actions (
  id          bigint PRIMARY KEY,                   -- cấp trong transaction giữ advisory lock, không hở số
  occurred_at timestamptz NOT NULL,
  actor_id    uuid NOT NULL REFERENCES users(id),
  action      text NOT NULL,                        -- device.view_live, device.lock, audit.search, audit.export...
  target_type text NOT NULL,
  target_id   text NOT NULL,
  reason      text,
  source_ip   inet NOT NULL,
  payload_raw bytea NOT NULL,
  prev_hash   bytea NOT NULL CHECK (octet_length(prev_hash) = 32),
  row_hash    bytea NOT NULL CHECK (octet_length(row_hash) = 32)
);
CREATE INDEX admin_actions_actor_idx  ON admin_actions (actor_id, occurred_at DESC);
CREATE INDEX admin_actions_target_idx ON admin_actions (target_type, target_id, occurred_at DESC);

CREATE TABLE chain_anchors (                        -- biên nhận neo ra kho WORM ngoài DB
  id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  anchored_at timestamptz NOT NULL DEFAULT now(),
  merkle_root bytea NOT NULL CHECK (octet_length(merkle_root) = 32),
  leaf_count  int NOT NULL,
  object_uri  text NOT NULL
);

CREATE TABLE admin_sessions (
  token_sha256 bytea PRIMARY KEY,
  user_id      uuid NOT NULL REFERENCES users(id),
  csrf_token   text NOT NULL,
  auth_time    timestamptz NOT NULL,                -- lần xác thực MFA gần nhất, dùng cho thao tác nhạy cảm
  expires_at   timestamptz NOT NULL
);

-- Tạo sẵn phân vùng theo tháng (UTC). Server gọi hằng ngày; thiếu phân vùng thì INSERT lỗi.
-- +goose StatementBegin
CREATE FUNCTION ensure_audit_partitions(months_ahead int) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  parent text;
  m date;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtext('ensure_audit_partitions'));
  FOREACH parent IN ARRAY ARRAY['audit_logs_security', 'audit_logs_web'] LOOP
    FOR i IN 0..least(months_ahead, 24) LOOP
      m := (date_trunc('month', now() AT TIME ZONE 'UTC') + make_interval(months => i))::date;
      EXECUTE format('CREATE TABLE IF NOT EXISTS %I PARTITION OF %I FOR VALUES FROM (%L) TO (%L)',
        parent || to_char(m, '_YYYY_MM'), parent, m || ' 00:00:00Z',
        (m + interval '1 month')::date || ' 00:00:00Z');
    END LOOP;
  END LOOP;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION ensure_audit_partitions(int) FROM PUBLIC;
SELECT ensure_audit_partitions(3);

-- Chống sửa/xóa: lớp 1 là quyền, lớp 2 là trigger, lớp 3 là chain_anchors.
-- +goose StatementBegin
CREATE FUNCTION forbid_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION '% is append-only', TG_TABLE_NAME USING ERRCODE = 'insufficient_privilege';
END $$;
-- +goose StatementEnd
CREATE TRIGGER audit_logs_append_only    BEFORE UPDATE OR DELETE ON audit_logs
  FOR EACH ROW EXECUTE FUNCTION forbid_mutation();
CREATE TRIGGER audit_batches_append_only BEFORE UPDATE OR DELETE ON audit_batches
  FOR EACH ROW EXECUTE FUNCTION forbid_mutation();
CREATE TRIGGER admin_actions_append_only BEFORE UPDATE OR DELETE ON admin_actions
  FOR EACH ROW EXECUTE FUNCTION forbid_mutation();

-- +goose StatementBegin
DO $$ BEGIN                                         -- role dùng chung cả cluster
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'dlp_app') THEN CREATE ROLE dlp_app NOLOGIN; END IF;
END $$;
-- +goose StatementEnd
-- Không cấp gì trên phân vùng con: server buộc đi qua bảng cha.
GRANT SELECT, INSERT ON users, devices, device_certificates, enrollment_tokens, audit_chain_heads,
  audit_batches, audit_logs, live_telemetry, dlp_rules, policy_bundles, incidents, lock_commands,
  recovery_code_issues, admin_actions, chain_anchors, admin_sessions TO dlp_app;
GRANT UPDATE ON users, devices, device_certificates, enrollment_tokens, audit_chain_heads,
  live_telemetry, incidents, lock_commands TO dlp_app;
GRANT UPDATE (rollout_pct) ON policy_bundles TO dlp_app;
GRANT DELETE ON live_telemetry, admin_sessions TO dlp_app;
GRANT EXECUTE ON FUNCTION ensure_audit_partitions(int) TO dlp_app;
