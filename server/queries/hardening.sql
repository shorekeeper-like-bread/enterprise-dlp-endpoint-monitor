-- name: LockAnchor :exec
SELECT pg_advisory_xact_lock(hashtext('chain_anchors'));

-- name: LastAnchor :one
SELECT * FROM chain_anchors ORDER BY id DESC LIMIT 1;

-- name: InsertAnchor :exec
INSERT INTO chain_anchors (anchored_at, merkle_root, leaf_count, object_uri) VALUES ($1, $2, $3, $4);

-- name: HeadsSince :many
-- Hash cuối của chuỗi đã bao mọi event trước nó, nên mỗi chuỗi chỉ cần một dòng.
SELECT DISTINCT ON (device_id, stream) device_id, stream, last_seq, head_hash FROM audit_batches
WHERE received_at >= sqlc.arg(since) ORDER BY device_id, stream, last_seq DESC;

-- name: GetAdminRowHash :one
SELECT row_hash FROM admin_actions WHERE id = $1;

-- name: ListAnchorRoots :many
SELECT merkle_root, object_uri FROM chain_anchors WHERE anchored_at >= sqlc.arg(since) ORDER BY id;

-- name: UnmatchedHeads :many
-- Trả vị trí (từ 1) của những hash đã neo mà DB không có batch tương ứng.
SELECT a.n::int AS n FROM (SELECT generate_subscripts(sqlc.arg(seqs)::bigint[], 1) AS n, unnest(sqlc.arg(devices)::uuid[]) AS device_id,
  unnest(sqlc.arg(streams)::text[]) AS stream, unnest(sqlc.arg(seqs)::bigint[]) AS last_seq, unnest(sqlc.arg(heads)::bytea[]) AS head_hash) a
WHERE NOT EXISTS (SELECT 1 FROM audit_batches b WHERE b.device_id = a.device_id AND b.stream = a.stream
  AND b.last_seq = a.last_seq AND b.head_hash = a.head_hash);

-- name: OpenRestore :one
SELECT * FROM restores WHERE accept_until > now() ORDER BY restored_at DESC LIMIT 1;

-- name: InsertRestore :exec
INSERT INTO restores (id, restored_at, accept_until, admin_last_id, actor_id, reason) VALUES ($1, $2, $3, $4, $5, $6);

-- name: ListRestores :many
SELECT * FROM restores ORDER BY restored_at;

-- name: InsertGap :execrows
INSERT INTO audit_gaps (device_id, stream, from_seq, to_seq, restore_id) VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING;

-- name: ListGaps :many
SELECT * FROM audit_gaps ORDER BY device_id, stream, from_seq;

-- name: ListChainGaps :many
SELECT * FROM audit_gaps WHERE device_id = $1 AND stream = $2;

-- name: AdoptCertificate :execrows
-- Chứng chỉ do CA của ta cấp trước lúc khôi phục nhưng sau bản sao lưu nên DB không biết. Máy phải còn hoạt động.
INSERT INTO device_certificates (serial_hex, device_id, spki_sha256, spki_der, not_after, issuer_key_id)
SELECT sqlc.arg(serial_hex), d.id, sqlc.arg(spki_sha256), sqlc.arg(spki_der), sqlc.arg(not_after), sqlc.arg(issuer_key_id)
FROM devices d WHERE d.id = sqlc.arg(device_id) AND d.enroll_state = 'active' AND EXISTS (
  SELECT 1 FROM restores r WHERE r.accept_until > now() AND sqlc.arg(issued_at)::timestamptz <= r.restored_at)
ON CONFLICT DO NOTHING;

-- name: SilentDevices :many
-- Máy đang chạy bỗng im lặng: không báo tắt máy, ngủ, dừng dịch vụ hay bị gỡ trước đó.
SELECT d.id, d.last_seen_at FROM devices d
WHERE d.enroll_state = 'active' AND d.last_seen_at < now() - sqlc.arg(quiet)::interval AND d.last_seen_at > now() - interval '1 day'
  AND NOT EXISTS (SELECT 1 FROM audit_logs a WHERE a.device_id = d.id AND a.stream = 'SECURITY'
    AND a.received_at > d.last_seen_at - interval '3 minutes' AND a.event_type IN ('agent.stopped', 'agent.uninstalled', 'system.power'))
  AND NOT EXISTS (SELECT 1 FROM incidents i WHERE i.device_id = d.id AND i.rule_ids = ARRAY['R-OPS-03']
    AND (i.status IN ('open', 'investigating') OR i.opened_at > d.last_seen_at));

-- name: CountActiveDevices :one
SELECT count(*) FROM devices WHERE enroll_state = 'active';

-- name: CloseReturned :many
-- Máy đã nối lại, chuỗi log nguyên vẹn và agent không khởi động lại trong lúc im lặng: chỉ là mất mạng.
UPDATE incidents i SET status = 'closed', resolution = 'Hệ thống tự đóng: máy chỉ mất mạng, agent vẫn chạy suốt thời gian đó.'
FROM devices d WHERE d.id = i.device_id AND i.rule_ids = ARRAY['R-OPS-03'] AND i.status = 'open'
  AND d.last_seen_at > i.opened_at AND d.last_seen_at > now() - interval '45 seconds'
  AND NOT EXISTS (SELECT 1 FROM audit_chain_heads h WHERE h.device_id = i.device_id AND h.broken_at IS NOT NULL)
  AND EXISTS (SELECT 1 FROM audit_logs a WHERE a.device_id = i.device_id AND a.stream = 'SECURITY' AND a.received_at > i.opened_at)
  AND NOT EXISTS (SELECT 1 FROM audit_logs a WHERE a.device_id = i.device_id AND a.stream = 'SECURITY'
    AND a.received_at > i.opened_at AND a.event_type IN ('agent.started', 'agent.tamper'))
RETURNING i.device_id;

-- name: RaiseFleetAlert :execrows
-- Mỗi loại chỉ có một báo động đang chờ xử lý.
INSERT INTO fleet_alerts (id, kind, summary) SELECT sqlc.arg(id), sqlc.arg(kind), sqlc.arg(summary)
WHERE NOT EXISTS (SELECT 1 FROM fleet_alerts WHERE kind = sqlc.arg(kind) AND acked_at IS NULL);

-- name: MaxPolicyVersion :one
-- Sau khi khôi phục DB, máy trạm có thể đang giữ gói mới hơn. Giới hạn để một máy báo bừa không đẩy số lên vô lý.
SELECT COALESCE(max(policy_version), 0)::bigint FROM devices
WHERE enroll_state = 'active' AND policy_version <= sqlc.arg(latest)::bigint + 10000;
