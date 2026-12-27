-- name: LockPolicy :exec
-- Xếp hàng mọi thay đổi luật và gói policy, để số phiên bản không trùng.
SELECT pg_advisory_xact_lock(hashtext('policy'));

-- name: SeedRule :exec
INSERT INTO dlp_rules (rule_id, version, mode, definition, created_by)
SELECT sqlc.arg(rule_id), sqlc.arg(version), sqlc.arg(mode), sqlc.arg(definition), sqlc.arg(created_by)
WHERE NOT EXISTS (SELECT 1 FROM dlp_rules WHERE rule_id = sqlc.arg(rule_id));

-- name: InsertRule :exec
INSERT INTO dlp_rules (rule_id, version, mode, definition, created_by) VALUES ($1, $2, $3, $4, $5);

-- name: ListCurrentRules :many
SELECT DISTINCT ON (rule_id) rule_id, version, definition, created_at FROM dlp_rules ORDER BY rule_id, version DESC;

-- name: ListRuleVersions :many
SELECT r.version, r.mode, r.definition, r.created_at, r.created_by, u.display_name AS author
FROM dlp_rules r JOIN users u ON u.id = r.created_by WHERE r.rule_id = $1 ORDER BY r.version DESC LIMIT 200;

-- name: RuleIncidents :many
-- Tỷ lệ báo giả trong 14 ngày, căn cứ để cho một luật được khóa máy.
SELECT rule::text AS rule_id, count(*)::bigint AS total, count(*) FILTER (WHERE status = 'false_positive')::bigint AS false_positive,
  count(*) FILTER (WHERE status = 'false_positive' AND max_score >= 85)::bigint AS false_critical
FROM incidents, unnest(rule_ids) AS rule WHERE opened_at > now() - interval '14 days' GROUP BY 1;

-- name: LatestBundle :one
SELECT * FROM policy_bundles ORDER BY version DESC LIMIT 1;

-- name: StableBundle :one
SELECT * FROM policy_bundles WHERE rollout_pct = 100 ORDER BY version DESC LIMIT 1;

-- name: ListBundles :many
SELECT b.version, b.rollout_pct, b.created_at, u.display_name AS author,
  (SELECT count(*) FROM devices d WHERE d.policy_version = b.version AND d.enroll_state = 'active')::bigint AS devices
FROM policy_bundles b JOIN users u ON u.id = b.created_by ORDER BY b.version DESC LIMIT 50;

-- name: InsertBundle :exec
INSERT INTO policy_bundles (version, payload, signature, key_id, rollout_pct, created_by) VALUES ($1, $2, $3, $4, $5, $6);

-- name: SetRollout :execrows
UPDATE policy_bundles SET rollout_pct = $2 WHERE version = $1;

-- name: InsertLocalLock :exec
-- Agent tự khóa nên không có lệnh ký; ack giữ luật và các bước máy báo về.
INSERT INTO lock_commands (id, device_id, command_seq, action, lock_id, origin, incident_id, reason, state, expires_at, delivered_at, acked_at, ack)
VALUES (sqlc.arg(id), sqlc.arg(device_id), sqlc.arg(command_seq), sqlc.arg(action), sqlc.arg(lock_id), 'agent_local',
  (SELECT i.id FROM incidents i WHERE i.id = sqlc.narg(incident_id) AND i.device_id = sqlc.arg(device_id)),
  sqlc.arg(reason), 'APPLIED', now(), now(), now(), sqlc.arg(ack));

-- name: RunawayRules :many
-- Một luật tự khóa quá 3 máy hoặc 2% fleet (lấy số lớn hơn) trong 10 phút thì coi như luật sai.
SELECT (r ->> 'rule_id')::text AS rule_id, (r ->> 'version')::int AS version, count(DISTINCT c.device_id)::bigint AS devices
FROM lock_commands c CROSS JOIN LATERAL jsonb_array_elements(c.ack -> 'rules') AS r
WHERE c.origin = 'agent_local' AND c.created_at > now() - interval '10 minutes'
GROUP BY 1, 2
HAVING count(DISTINCT c.device_id) > greatest(3, (SELECT count(*) * 0.02 FROM devices WHERE enroll_state = 'active'));

-- name: InsertFleetAlert :exec
INSERT INTO fleet_alerts (id, kind, summary) VALUES ($1, $2, $3);

-- name: ListFleetAlerts :many
SELECT id, kind, summary, created_at FROM fleet_alerts WHERE acked_at IS NULL ORDER BY created_at DESC LIMIT 20;

-- name: AckFleetAlert :execrows
UPDATE fleet_alerts SET acked_by = sqlc.arg(acked_by), acked_at = now() WHERE id = $1 AND acked_at IS NULL;
