-- name: CreateUser :exec
INSERT INTO users (id, kind, oidc_subject, employee_code, display_name, email, department, admin_role, scope_departments)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, COALESCE(sqlc.arg(scope_departments)::text[], '{}'));

-- name: GetActiveAdminBySubject :one
SELECT * FROM users WHERE oidc_subject = $1 AND kind = 'admin' AND status = 'active';

-- name: AckNotice :execrows
UPDATE users SET notice_ack_at = now() WHERE id = $1 AND kind = 'employee' AND notice_ack_at IS NULL;

-- name: HasAckedNotice :one
SELECT EXISTS (SELECT 1 FROM users WHERE id = $1 AND status = 'active' AND notice_ack_at IS NOT NULL);

-- name: CreateEnrollmentToken :exec
INSERT INTO enrollment_tokens (id, token_sha256, max_uses, expected_serial, owner_user_id, require_approval, expires_at, created_by, department)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9);

-- name: ListInstallCodes :many
SELECT id, department, max_uses, used_count, expires_at, created_at FROM enrollment_tokens
WHERE require_approval AND revoked_at IS NULL AND expires_at > now() AND used_count < max_uses ORDER BY created_at DESC LIMIT 200;

-- name: RevokeEnrollmentToken :execrows
UPDATE enrollment_tokens SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL;

-- name: UseEnrollmentToken :one
UPDATE enrollment_tokens SET used_count = used_count + 1
WHERE token_sha256 = $1 AND used_count < max_uses AND expires_at > now() AND revoked_at IS NULL
  AND (expected_serial IS NULL OR expected_serial = sqlc.arg(serial)::text)
RETURNING owner_user_id, require_approval, COALESCE((SELECT u.department FROM users u WHERE u.id = enrollment_tokens.owner_user_id), enrollment_tokens.department, '')::text AS department;

-- name: CreateDevice :exec
INSERT INTO devices (id, hostname, serial_number, owner_user_id, os_platform, os_version, agent_version, capabilities, enroll_state,
  manufacturer, model, logon_account, logon_name, department, hardware)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15);

-- name: UpdateMachineInfo :exec
-- Máy chưa đọc được gì thì giữ giá trị cũ. Tên hiển thị đi theo tài khoản nên thay cả hai cùng lúc.
UPDATE devices SET hostname = COALESCE(NULLIF(sqlc.arg(hostname)::text, ''), hostname),
  manufacturer = COALESCE(NULLIF(sqlc.arg(manufacturer)::text, ''), manufacturer), model = COALESCE(NULLIF(sqlc.arg(model)::text, ''), model),
  logon_name = CASE WHEN sqlc.arg(logon_account)::text = '' THEN logon_name ELSE sqlc.arg(logon_name)::text END,
  logon_account = COALESCE(NULLIF(sqlc.arg(logon_account)::text, ''), logon_account),
  hardware = CASE WHEN sqlc.arg(hardware)::jsonb = '{}' THEN hardware ELSE sqlc.arg(hardware)::jsonb END
WHERE id = $1;

-- name: CreateDeviceCertificate :exec
INSERT INTO device_certificates (serial_hex, device_id, spki_sha256, spki_der, not_after, issuer_key_id) VALUES ($1, $2, $3, $4, $5, $6);

-- name: CreateChainHead :exec
INSERT INTO audit_chain_heads (device_id, stream, head_hash) VALUES ($1, $2, $3);

-- name: GetCertificateAuth :one
SELECT d.id AS device_id, d.enroll_state, c.revoked_at
FROM device_certificates c JOIN devices d ON d.id = c.device_id
WHERE c.serial_hex = $1;

-- name: GetDevice :one
SELECT * FROM devices WHERE id = $1;

-- name: ListDevices :many
SELECT * FROM devices WHERE id > sqlc.arg(after_id) ORDER BY id LIMIT sqlc.arg(max_rows);

-- name: SerialStates :many
SELECT DISTINCT enroll_state FROM devices WHERE serial_number = $1 AND enroll_state <> 'retired';

-- name: ListReplaced :many
-- Bản ghi cũ của chính máy đang chờ này: cùng serial, chưa cho nghỉ.
SELECT o.id, o.hostname, COALESCE(o.enroll_state = 'active' AND o.last_seen_at > now() - interval '45 seconds', false)::boolean AS online
FROM devices n JOIN devices o ON o.serial_number = n.serial_number AND o.id <> n.id
WHERE n.id = $1 AND n.enroll_state = 'pending' AND o.enroll_state <> 'retired' ORDER BY o.id FOR UPDATE OF o;

-- name: ApproveDevice :execrows
UPDATE devices SET enroll_state = 'active', owner_user_id = sqlc.arg(owner_user_id)::uuid,
  department = COALESCE((SELECT u.department FROM users u WHERE u.id = sqlc.arg(owner_user_id)::uuid), department)
WHERE devices.id = $1 AND enroll_state = 'pending';

-- name: AssignDevice :execrows
UPDATE devices SET enroll_state = 'active', owner_user_id = sqlc.arg(owner_user_id)::uuid, department = sqlc.arg(department)::text
WHERE id = $1 AND enroll_state IN ('pending', 'active');

-- name: FindEmployeeByCode :one
SELECT id, notice_ack_at FROM users WHERE kind = 'employee' AND lower(employee_code) = lower(sqlc.arg(code)::text);

-- name: UpdateEmployee :exec
UPDATE users SET display_name = $2, department = $3, status = 'active' WHERE id = $1 AND kind = 'employee';

-- name: MoveUserDevices :exec
UPDATE devices SET department = $2 WHERE owner_user_id = $1;

-- name: CloseDevice :execrows
UPDATE devices SET enroll_state = sqlc.arg(new_state) WHERE id = $1 AND enroll_state <> 'retired';

-- name: RevokeCertificates :exec
UPDATE device_certificates SET revoked_at = now() WHERE device_id = $1 AND revoked_at IS NULL;

-- name: TouchDevice :exec
UPDATE devices SET last_seen_at = now(), agent_version = $2, capabilities = $3, internal_ip = $4,
  risk_score = $5, policy_version = $6
WHERE id = $1;

-- name: UpsertLiveTelemetry :exec
INSERT INTO live_telemetry (device_id, observed_at, foreground, top_processes, health)
VALUES ($1, now(), $2, $3, $4)
ON CONFLICT (device_id) DO UPDATE SET observed_at = excluded.observed_at, foreground = excluded.foreground,
  top_processes = excluded.top_processes, health = excluded.health;

-- name: GetPolicyBundleFor :one
SELECT * FROM policy_bundles WHERE rollout_pct > sqlc.arg(bucket)::int ORDER BY version DESC LIMIT 1;

-- name: EnsureAuditPartitions :exec
SELECT ensure_audit_partitions($1);

-- name: SetRemovable :execrows
UPDATE devices SET removable_until = sqlc.narg(until) WHERE id = $1 AND enroll_state = 'active';

-- name: RemovableUntil :one
SELECT removable_until FROM devices WHERE id = $1;

-- name: RenameDevice :execrows
UPDATE devices SET label = sqlc.arg(label)::text WHERE id = $1;
