-- +goose Up
-- Luật, gói policy và cầu dao toàn fleet (Phase 4).

-- Người thực hiện của những việc server tự làm: nạp luật mặc định, ngắt luật khóa nhầm.
ALTER TABLE users DROP CONSTRAINT users_kind_check;
ALTER TABLE users ADD CONSTRAINT users_kind_check CHECK (kind IN ('employee','admin','system'));
INSERT INTO users (id, kind, display_name) VALUES ('00000000-0000-0000-0000-000000000001', 'system', 'Hệ thống');

CREATE TABLE fleet_alerts (                         -- báo động của cả fleet, hiện tới khi có người nhận xử lý
  id         uuid PRIMARY KEY,
  kind       text NOT NULL CHECK (kind IN ('breaker')),
  summary    text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  acked_by   uuid REFERENCES users(id),
  acked_at   timestamptz
);
CREATE INDEX fleet_alerts_open_idx ON fleet_alerts (created_at DESC) WHERE acked_at IS NULL;
CREATE INDEX lock_commands_local_idx ON lock_commands (created_at) WHERE origin = 'agent_local';
GRANT SELECT, INSERT, UPDATE ON fleet_alerts TO dlp_app;
