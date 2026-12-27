-- name: ListFleet :many
-- lost: máy im lặng mà trước đó không báo tắt máy, ngủ, dừng dịch vụ hay bị gỡ. removed: máy báo gỡ rồi im hẳn.
SELECT sqlc.embed(d), u.display_name AS owner_name,
  COALESCE(t.foreground ->> 'process_name', '')::text AS app,
  COALESCE(d.enroll_state = 'active' AND d.last_seen_at < now() - interval '45 seconds' AND NOT EXISTS (
    SELECT 1 FROM audit_logs a WHERE a.device_id = d.id AND a.stream = 'SECURITY' AND a.received_at > d.last_seen_at - interval '3 minutes'
      AND a.event_type IN ('agent.stopped', 'agent.uninstalled', 'system.power')), false)::boolean AS lost,
  COALESCE(d.enroll_state = 'active' AND d.last_seen_at < now() - interval '45 seconds' AND EXISTS (
    SELECT 1 FROM audit_logs a WHERE a.device_id = d.id AND a.stream = 'SECURITY' AND a.received_at > d.last_seen_at - interval '3 minutes'
      AND a.event_type = 'agent.uninstalled'), false)::boolean AS removed,
  EXISTS (SELECT 1 FROM lock_commands c WHERE c.device_id = d.id AND c.action <> 'UNLOCK' AND c.state IN ('PENDING', 'DELIVERED'))::boolean AS lock_pending
FROM devices d LEFT JOIN users u ON u.id = d.owner_user_id LEFT JOIN live_telemetry t ON t.device_id = d.id
WHERE d.id > sqlc.arg(after_id) AND (sqlc.narg(ids)::uuid[] IS NULL OR d.id = ANY (sqlc.narg(ids)::uuid[])) ORDER BY d.id LIMIT sqlc.arg(max_rows);

-- name: ListUserDevices :many
SELECT id FROM devices WHERE owner_user_id = sqlc.arg(user_id)::uuid;

-- name: OverviewCounts :one
SELECT count(*) FILTER (WHERE status IN ('open', 'investigating'))::bigint AS open_incidents,
  count(*) FILTER (WHERE status IN ('open', 'investigating') AND max_score >= 85)::bigint AS open_critical,
  (SELECT count(*) FROM audit_chain_heads WHERE broken_at IS NOT NULL)::bigint AS broken_chains
FROM incidents;

-- name: HourlyEvents :many
SELECT date_trunc('hour', received_at)::timestamptz AS hour, severity, count(*)::bigint AS events
FROM audit_logs WHERE stream = 'SECURITY' AND received_at >= sqlc.arg(since) GROUP BY 1, 2 ORDER BY 1, 2;

-- name: ListBatchHashes :many
SELECT seq, prev_hash, event_hash, payload_raw, details FROM audit_logs
WHERE stream = $1 AND device_id = $2 AND received_at = $3 AND batch_id = $4 AND seq >= sqlc.arg(from_seq) ORDER BY seq;

-- name: ListBatchesByID :many
SELECT * FROM audit_batches WHERE id = ANY (sqlc.arg(ids)::uuid[]) ORDER BY stream, first_seq;

-- name: GetOwner :one
SELECT display_name FROM users WHERE id = $1;

-- name: GetLiveTelemetry :one
SELECT * FROM live_telemetry WHERE device_id = $1;

-- name: ListCertificates :many
SELECT serial_hex, not_after, revoked_at FROM device_certificates WHERE device_id = $1 ORDER BY not_after DESC LIMIT 20;

-- name: ListEmployees :many
SELECT id, employee_code, display_name, department, notice_ack_at FROM users
WHERE kind = 'employee' AND status = 'active' ORDER BY display_name, id LIMIT 5000;

-- name: ListAdmins :many
SELECT id, display_name, admin_role FROM users WHERE kind = 'admin' AND status = 'active' ORDER BY display_name;

-- name: LimitStatement :exec
SET LOCAL statement_timeout = '15s';

-- name: ListDeviceLocks :many
SELECT c.*, u.display_name AS requested_by_name FROM lock_commands c LEFT JOIN users u ON u.id = c.requested_by
WHERE c.device_id = $1 ORDER BY c.created_at DESC LIMIT 100;

-- name: SerializeActor :exec
SELECT pg_advisory_xact_lock(hashtext('lock:' || sqlc.arg(actor)::text));

-- name: CountOtherLockedDevices :one
SELECT count(DISTINCT device_id) FROM lock_commands
WHERE requested_by = sqlc.arg(actor)::uuid AND device_id <> sqlc.arg(device_id) AND action <> 'UNLOCK' AND created_at > now() - interval '1 hour';

-- name: HasLockApproval :one
SELECT EXISTS (SELECT 1 FROM lock_approvals WHERE requested_for = $1 AND expires_at > now());

-- name: CreateLockApproval :exec
INSERT INTO lock_approvals (id, requested_for, approved_by, reason, expires_at) VALUES ($1, $2, $3, $4, $5);

-- name: CreateRecoveryIssue :exec
INSERT INTO recovery_code_issues (id, device_id, challenge_sha256, issued_by, reason) VALUES ($1, $2, $3, $4, $5);

-- name: ListIncidents :many
SELECT i.*, d.hostname, u.display_name AS owner_name, a.display_name AS assignee_name
FROM incidents i JOIN devices d ON d.id = i.device_id LEFT JOIN users u ON u.id = d.owner_user_id LEFT JOIN users a ON a.id = i.assignee_id
WHERE (sqlc.arg(only_open)::boolean = false OR i.status IN ('open', 'investigating'))
  AND (sqlc.narg(device_id)::uuid IS NULL OR i.device_id = sqlc.narg(device_id))
  AND (i.opened_at, i.id) < (sqlc.arg(before_at)::timestamptz, sqlc.arg(before_id)::uuid)
ORDER BY i.opened_at DESC, i.id DESC LIMIT sqlc.arg(max_rows);

-- name: GetIncident :one
SELECT i.*, d.hostname, u.display_name AS owner_name, a.display_name AS assignee_name
FROM incidents i JOIN devices d ON d.id = i.device_id LEFT JOIN users u ON u.id = d.owner_user_id LEFT JOIN users a ON a.id = i.assignee_id
WHERE i.id = $1;

-- name: UpdateIncident :execrows
UPDATE incidents SET status = COALESCE(sqlc.narg(status), status), assignee_id = COALESCE(sqlc.narg(assignee_id), assignee_id),
  resolution = COALESCE(sqlc.narg(resolution), resolution)
WHERE id = $1;

-- name: AddIncidentNote :exec
INSERT INTO incident_notes (id, incident_id, author_id, body) VALUES ($1, $2, $3, $4);

-- name: ListIncidentNotes :many
SELECT n.id, n.body, n.created_at, u.display_name AS author FROM incident_notes n JOIN users u ON u.id = n.author_id
WHERE n.incident_id = $1 ORDER BY n.created_at, n.id;

-- name: GetEvent :one
SELECT * FROM audit_logs WHERE event_id = $1 ORDER BY received_at LIMIT 1;

-- name: GetBatch :one
SELECT * FROM audit_batches WHERE id = $1;

-- name: WebCategorySummary :many
SELECT COALESCE(details ->> 'site_category', 'uncategorized')::text AS category,
  sum(COALESCE((details ->> 'visit_count')::bigint, 0))::bigint AS visits, sum(COALESCE((details ->> 'active_s')::bigint, 0))::bigint AS active_s
FROM audit_logs WHERE stream = 'WEB' AND device_id = $1 AND received_at >= sqlc.arg(from_at) AND received_at < sqlc.arg(to_at)
GROUP BY 1 ORDER BY 2 DESC;

-- name: ListAnchorsSince :many
SELECT * FROM chain_anchors WHERE anchored_at >= sqlc.arg(since) ORDER BY id LIMIT 10;
