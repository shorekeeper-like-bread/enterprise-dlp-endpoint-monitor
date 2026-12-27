-- +goose Up
-- Phase 5: neo ra kho WORM, phục hồi từ bản sao lưu, máy bỗng im lặng.

-- Mỗi lần khôi phục DB từ bản sao lưu. Trong thời gian accept_until, server chấp nhận máy trạm nối tiếp
-- từ sau chỗ DB bị thiếu và nhận lại chứng chỉ đã gia hạn sau thời điểm sao lưu.
CREATE TABLE restores (
  id            uuid PRIMARY KEY,
  restored_at   timestamptz NOT NULL DEFAULT now(),
  accept_until  timestamptz NOT NULL,
  admin_last_id bigint NOT NULL,                    -- dòng admin_actions cuối cùng còn lại sau khi khôi phục
  actor_id      uuid NOT NULL REFERENCES users(id),
  reason        text NOT NULL CHECK (char_length(btrim(reason)) >= 10)
);

CREATE TABLE audit_gaps (                           -- đoạn log mất do khôi phục, mỗi chuỗi một lần cho mỗi lần khôi phục
  device_id  uuid NOT NULL REFERENCES devices(id),
  stream     text NOT NULL,
  from_seq   bigint NOT NULL,
  to_seq     bigint NOT NULL,
  restore_id uuid NOT NULL REFERENCES restores(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (device_id, stream, restore_id),
  CHECK (to_seq >= from_seq)
);

CREATE TRIGGER restores_append_only      BEFORE UPDATE OR DELETE ON restores
  FOR EACH ROW EXECUTE FUNCTION forbid_mutation();
CREATE TRIGGER audit_gaps_append_only    BEFORE UPDATE OR DELETE ON audit_gaps
  FOR EACH ROW EXECUTE FUNCTION forbid_mutation();
CREATE TRIGGER chain_anchors_append_only BEFORE UPDATE OR DELETE ON chain_anchors
  FOR EACH ROW EXECUTE FUNCTION forbid_mutation();

-- Bộ pin CA và khóa ký phát cho máy trạm, mỗi lần xoay khóa thêm một dòng.
CREATE TABLE trust_bundles (
  version    bigint PRIMARY KEY,
  payload    bytea NOT NULL,
  signature  bytea NOT NULL,
  key_id     text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TRIGGER trust_bundles_append_only BEFORE UPDATE OR DELETE ON trust_bundles
  FOR EACH ROW EXECUTE FUNCTION forbid_mutation();
ALTER TABLE devices ADD COLUMN trust_version bigint NOT NULL DEFAULT 0;
-- Mã khóa (Authority Key Identifier) của CA đã cấp, để biết còn máy nào dùng chứng chỉ của CA cũ.
ALTER TABLE device_certificates ADD COLUMN issuer_key_id bytea;

CREATE INDEX audit_batches_received_idx ON audit_batches (received_at);
CREATE INDEX audit_batches_last_seq_idx ON audit_batches (device_id, stream, last_seq);

ALTER TABLE fleet_alerts DROP CONSTRAINT fleet_alerts_kind_check;
ALTER TABLE fleet_alerts ADD CONSTRAINT fleet_alerts_kind_check CHECK (kind IN ('breaker', 'anchor', 'outage', 'partition'));

GRANT SELECT ON restores TO dlp_app;
GRANT SELECT, INSERT ON audit_gaps, trust_bundles TO dlp_app;
