-- name: AllocateCommandSeq :one
-- Máy báo đã chạy lệnh số lớn hơn (DB vừa khôi phục từ bản cũ) thì đánh số tiếp từ đó, nếu không máy coi lệnh mới là phát lại.
UPDATE devices SET next_command_seq = greatest(next_command_seq, last_applied_command_seq + 1) + 1 WHERE id = $1
RETURNING (next_command_seq - 1)::bigint AS command_seq, lock_id, enroll_state;

-- name: InsertLockCommand :exec
INSERT INTO lock_commands (id, device_id, command_seq, action, lock_id, origin, requested_by, incident_id, reason,
  signed_payload, signature, key_id, created_at, expires_at, idempotency_key)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15);

-- name: GetLockCommand :one
SELECT * FROM lock_commands WHERE id = $1;

-- name: GetLockCommandByIdempotencyKey :one
SELECT * FROM lock_commands WHERE idempotency_key = $1;

-- name: LatestOutstandingLock :one
SELECT lock_id FROM lock_commands
WHERE device_id = $1 AND action <> 'UNLOCK' AND state IN ('PENDING','DELIVERED','PARTIAL')
ORDER BY command_seq DESC LIMIT 1;

-- name: ListDeliverableCommands :many
SELECT * FROM lock_commands
WHERE device_id = $1 AND state IN ('PENDING','DELIVERED') AND expires_at > now()
ORDER BY command_seq;

-- name: MarkCommandDelivered :execrows
UPDATE lock_commands SET state = 'DELIVERED', delivered_at = now()
WHERE id = $1 AND device_id = $2 AND state = 'PENDING';

-- name: SupersedePending :many
-- Lệnh máy chưa nhận thì lệnh mới thay luôn, để máy offline không chạy lại cả chuỗi lệnh cũ khi có mạng.
UPDATE lock_commands SET state = 'SUPERSEDED'
WHERE device_id = $1 AND state = 'PENDING' AND command_seq < sqlc.arg(command_seq) RETURNING id;

-- name: AckCommand :exec
-- Lệnh có thể đã trên đường truyền lúc bị hủy hay bị thay; máy nói đã làm thì tin máy.
UPDATE lock_commands SET state = $3, acked_at = now(), delivered_at = COALESCE(delivered_at, now()), ack = $4
WHERE id = $1 AND device_id = $2 AND state IN ('PENDING','DELIVERED','PARTIAL','FAILED','CANCELLED','SUPERSEDED');

-- name: ApplyDeviceLockState :exec
UPDATE devices SET lock_state = $2, lock_id = $3,
  last_applied_command_seq = greatest(last_applied_command_seq, sqlc.arg(command_seq)::bigint)
WHERE id = $1;

-- name: ApplyAckedLockState :exec
UPDATE devices SET lock_state = $2, lock_id = $3, last_applied_command_seq = sqlc.arg(command_seq)::bigint
WHERE id = $1 AND last_applied_command_seq <= sqlc.arg(command_seq)::bigint;

-- name: CancelCommand :execrows
UPDATE lock_commands SET state = 'CANCELLED' WHERE id = $1 AND state = 'PENDING';

-- name: ExpireCommands :execrows
UPDATE lock_commands SET state = 'EXPIRED' WHERE state IN ('PENDING','DELIVERED') AND expires_at <= now();

-- name: SupersedeLocksBefore :execrows
UPDATE lock_commands SET state = 'SUPERSEDED'
WHERE device_id = $1 AND action <> 'UNLOCK' AND state IN ('PENDING','DELIVERED') AND created_at < sqlc.arg(unlocked_at);
