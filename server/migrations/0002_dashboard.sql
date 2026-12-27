-- +goose Up
-- Dashboard (Phase 3): tra cứu theo event_id, cursor theo thời gian, ghi chú sự cố, duyệt khóa nhiều máy.
CREATE INDEX audit_logs_event_idx  ON audit_logs (event_id);
CREATE INDEX audit_logs_cursor_idx ON audit_logs (received_at DESC, device_id DESC, seq DESC);
CREATE INDEX lock_commands_device_idx ON lock_commands (device_id, created_at DESC);
CREATE INDEX lock_commands_actor_idx  ON lock_commands (requested_by, created_at DESC);

CREATE TABLE incident_notes (
  id          uuid PRIMARY KEY,
  incident_id uuid NOT NULL REFERENCES incidents(id),
  author_id   uuid NOT NULL REFERENCES users(id),
  body        text NOT NULL CHECK (char_length(btrim(body)) BETWEEN 1 AND 5000),
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX incident_notes_incident_idx ON incident_notes (incident_id, created_at);

-- Khóa từ 5 máy trở lên trong một giờ cần một responder khác đồng ý.
CREATE TABLE lock_approvals (
  id            uuid PRIMARY KEY,
  requested_for uuid NOT NULL REFERENCES users(id),
  approved_by   uuid NOT NULL REFERENCES users(id),
  reason        text NOT NULL CHECK (char_length(btrim(reason)) >= 10),
  created_at    timestamptz NOT NULL DEFAULT now(),
  expires_at    timestamptz NOT NULL,
  CHECK (requested_for <> approved_by)
);
GRANT SELECT, INSERT ON incident_notes, lock_approvals TO dlp_app;
