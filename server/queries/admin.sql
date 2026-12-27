-- name: LockAdminChain :exec
SELECT pg_advisory_xact_lock(hashtext('admin_actions'));

-- name: LastAdminAction :one
SELECT id, row_hash FROM admin_actions ORDER BY id DESC LIMIT 1;

-- name: InsertAdminAction :exec
INSERT INTO admin_actions (id, occurred_at, actor_id, action, target_type, target_id, reason, source_ip, payload_raw, prev_hash, row_hash)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11);

-- name: ListAdminActions :many
SELECT * FROM admin_actions WHERE id < sqlc.arg(before_id) ORDER BY id DESC LIMIT sqlc.arg(max_rows);

-- name: WalkAdminActions :many
SELECT * FROM admin_actions WHERE id > sqlc.arg(after_id) ORDER BY id LIMIT 5000;

-- name: CreateSession :exec
INSERT INTO admin_sessions (token_sha256, user_id, csrf_token, auth_time, expires_at) VALUES ($1, $2, $3, $4, $5);

-- name: GetSession :one
-- machine_id: máy tính đang mở web, NULL nếu máy này không được cấp cho tài khoản này.
SELECT s.user_id, s.csrf_token, s.auth_time, u.display_name, u.admin_role, u.scope_departments,
  EXISTS (SELECT 1 FROM users o WHERE o.admin_role = 'owner')::boolean AS managed, m.id AS machine_id
FROM admin_sessions s JOIN users u ON u.id = s.user_id
LEFT JOIN console_machines m ON m.token_sha256 = sqlc.arg(machine_sha256)::bytea AND m.user_id = u.id AND m.revoked_at IS NULL
WHERE s.token_sha256 = $1 AND s.expires_at > now() AND u.status = 'active' AND u.kind = 'admin';

-- name: EnterScope :exec
-- Từ đây tới hết transaction chỉ thấy dữ liệu của các phòng ban này; xem 0006_owner.sql.
SELECT set_config('dlp.departments', (sqlc.arg(departments)::text[])::text, true), set_config('search_path', 'scoped, public', true),
  set_config('role', 'dlp_scoped', true);

-- name: HasOwner :one
SELECT EXISTS (SELECT 1 FROM users WHERE admin_role = 'owner');

-- name: LinkAdminByEmail :one
UPDATE users SET oidc_subject = sqlc.arg(subject)::text
WHERE kind = 'admin' AND status = 'active' AND oidc_subject IS NULL AND lower(email) = lower(sqlc.arg(email)::text) RETURNING *;

-- name: CreateConsoleMachine :exec
INSERT INTO console_machines (id, user_id, name, code_sha256, code_expires_at) VALUES ($1, $2, $3, $4, $5);

-- name: ActivateConsoleMachine :one
UPDATE console_machines m SET token_sha256 = sqlc.arg(token_sha256)::bytea, activated_at = now(), last_used_at = now(), code_sha256 = NULL, code_expires_at = NULL
FROM users u WHERE m.code_sha256 = sqlc.arg(code_sha256)::bytea AND m.code_expires_at > now() AND m.revoked_at IS NULL AND u.id = m.user_id AND u.status = 'active'
RETURNING m.id, m.user_id;

-- name: GetConsoleMachine :one
SELECT m.id, m.user_id FROM console_machines m JOIN users u ON u.id = m.user_id
WHERE m.token_sha256 = sqlc.arg(token_sha256)::bytea AND m.revoked_at IS NULL AND u.status = 'active';

-- name: TouchConsoleMachine :exec
UPDATE console_machines SET last_used_at = now() WHERE id = $1;

-- name: RevokeConsoleMachine :execrows
UPDATE console_machines SET revoked_at = now(), code_sha256 = NULL, code_expires_at = NULL WHERE id = $1 AND revoked_at IS NULL;

-- name: ListConsoleMachines :many
SELECT id, user_id, name, code_expires_at, activated_at, last_used_at, created_at FROM console_machines
WHERE revoked_at IS NULL AND (activated_at IS NOT NULL OR code_expires_at > now()) ORDER BY created_at;

-- name: ListAccounts :many
SELECT id, display_name, email, admin_role, status, scope_departments, created_at FROM users
WHERE kind = 'admin' ORDER BY admin_role = 'owner' DESC, display_name, id;

-- name: UpdateAccount :execrows
UPDATE users SET display_name = COALESCE(sqlc.narg(display_name), display_name), admin_role = COALESCE(sqlc.narg(admin_role), admin_role),
  status = COALESCE(sqlc.narg(status), status), scope_departments = COALESCE(sqlc.narg(scope_departments)::text[], scope_departments)
WHERE id = $1 AND kind = 'admin' AND admin_role <> 'owner';

-- name: ListDepartments :many
SELECT DISTINCT department::text AS department FROM (
  SELECT department FROM devices WHERE enroll_state IN ('pending', 'active') UNION SELECT department FROM users WHERE kind = 'employee' AND status = 'active'
  UNION SELECT department FROM enrollment_tokens WHERE revoked_at IS NULL AND expires_at > now() UNION SELECT unnest(scope_departments) FROM users WHERE kind = 'admin'
) d WHERE department IS NOT NULL ORDER BY 1;

-- name: DeleteSession :exec
DELETE FROM admin_sessions WHERE token_sha256 = $1;

-- name: PurgeSessions :exec
DELETE FROM admin_sessions WHERE expires_at <= now();
