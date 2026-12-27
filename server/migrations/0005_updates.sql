-- +goose Up
-- Bản cài agent. Chữ ký do khóa phát hành cất ngoài server tạo ra, nên chiếm được server hay database vẫn
-- không đưa được chương trình lạ xuống máy trạm.
CREATE TABLE agent_releases (
  version     text PRIMARY KEY CHECK (version ~ '^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,5}$'),
  manifest    bytea NOT NULL,
  signature   bytea NOT NULL,
  key_id      text NOT NULL,
  package     bytea NOT NULL,
  rollout_pct smallint NOT NULL DEFAULT 5 CHECK (rollout_pct BETWEEN 0 AND 100),
  created_by  uuid NOT NULL REFERENCES users(id),
  created_at  timestamptz NOT NULL DEFAULT now()
);
-- MSI vốn đã nén.
ALTER TABLE agent_releases ALTER COLUMN package SET STORAGE EXTERNAL;

GRANT SELECT, INSERT, UPDATE (rollout_pct) ON agent_releases TO dlp_app;
