-- name: InsertRelease :exec
INSERT INTO agent_releases (version, manifest, signature, key_id, package, rollout_pct, created_by) VALUES ($1, $2, $3, $4, $5, $6, $7);

-- name: ReleaseFor :one
-- Bản mới nhất dành cho máy thuộc nhóm này. string_to_array để 0.10.0 đứng sau 0.9.0.
SELECT version, manifest, signature, key_id FROM agent_releases WHERE rollout_pct > sqlc.arg(bucket)::int
ORDER BY string_to_array(version, '.')::int[] DESC LIMIT 1;

-- name: ReleaseSize :one
SELECT octet_length(package)::bigint FROM agent_releases WHERE version = $1 AND rollout_pct > sqlc.arg(bucket)::int;

-- name: ReleasePart :one
SELECT substring(package FROM sqlc.arg(start)::int FOR sqlc.arg(size)::int)::bytea AS part FROM agent_releases WHERE version = $1;

-- name: SetReleaseRollout :execrows
UPDATE agent_releases SET rollout_pct = $2 WHERE version = $1;

-- name: ListReleases :many
SELECT r.version, r.rollout_pct, r.created_at, r.key_id, octet_length(r.package)::bigint AS size, u.display_name AS author,
  (SELECT count(*) FROM devices d WHERE d.agent_version = r.version AND d.enroll_state = 'active')::bigint AS devices,
  (SELECT count(DISTINCT l.device_id) FROM audit_logs l WHERE l.stream = 'SECURITY' AND l.category = 'AGENT' AND l.received_at >= r.created_at
    AND l.event_type = 'agent.update_failed' AND l.details ->> 'version' = r.version)::bigint AS failed
FROM agent_releases r JOIN users u ON u.id = r.created_by
ORDER BY string_to_array(r.version, '.')::int[] DESC LIMIT 50;
