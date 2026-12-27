-- name: LockChainHead :one
SELECT last_seq, head_hash, broken_at FROM audit_chain_heads WHERE device_id = $1 AND stream = $2 FOR UPDATE;

-- name: AdvanceChainHead :exec
UPDATE audit_chain_heads SET last_seq = $3, head_hash = $4 WHERE device_id = $1 AND stream = $2;

-- name: MarkChainBroken :exec
UPDATE audit_chain_heads SET broken_at = now() WHERE device_id = $1 AND stream = $2 AND broken_at IS NULL;

-- name: InsertAuditBatch :exec
INSERT INTO audit_batches (id, device_id, stream, first_seq, last_seq, head_hash, signature, key_id, received_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9);

-- name: InsertAuditLogs :copyfrom
INSERT INTO audit_logs (stream, received_at, device_id, seq, event_id, batch_id, user_id, occurred_at, event_type,
  category, severity, risk_score, rule_ids, incident_id, search_text, details, payload_raw, prev_hash, event_hash)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19);

-- name: GetEventHash :one
SELECT event_hash FROM audit_logs WHERE stream = $1 AND device_id = $2 AND seq = $3;

-- name: OpenIncidentOnce :exec
INSERT INTO incidents (id, device_id, max_score, rule_ids, summary)
SELECT sqlc.arg(id), sqlc.arg(device_id), sqlc.arg(max_score), ARRAY[sqlc.arg(rule_id)::text], sqlc.arg(summary)
WHERE NOT EXISTS (
  SELECT 1 FROM incidents WHERE device_id = sqlc.arg(device_id) AND status IN ('open','investigating')
    AND sqlc.arg(rule_id)::text = ANY (rule_ids) AND summary = sqlc.arg(summary));

-- name: RecordIncidentEvent :exec
-- Agent quyết định event nào thuộc sự cố nào; server chỉ gộp lại.
INSERT INTO incidents (id, device_id, max_score, rule_ids, summary)
VALUES (sqlc.arg(id), sqlc.arg(device_id), sqlc.arg(score), sqlc.arg(rule_ids)::text[],
  COALESCE((SELECT definition ->> 'message' FROM dlp_rules WHERE rule_id = (sqlc.arg(rule_ids)::text[])[1] ORDER BY version DESC LIMIT 1), sqlc.arg(event_type)::text))
ON CONFLICT (id) DO UPDATE SET max_score = greatest(incidents.max_score, excluded.max_score),
  rule_ids = ARRAY(SELECT DISTINCT unnest(incidents.rule_ids || excluded.rule_ids) ORDER BY 1)
WHERE incidents.device_id = excluded.device_id;

-- name: ListChains :many
SELECT device_id, stream, last_seq, head_hash FROM audit_chain_heads ORDER BY device_id, stream;

-- name: ListBatches :many
SELECT * FROM audit_batches WHERE device_id = $1 AND stream = $2 ORDER BY last_seq;

-- name: ListDeviceKeys :many
SELECT spki_der FROM device_certificates WHERE device_id = $1;
