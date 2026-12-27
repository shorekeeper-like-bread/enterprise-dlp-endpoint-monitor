-- name: LockTrust :exec
SELECT pg_advisory_xact_lock(hashtext('trust'));

-- name: LatestTrust :one
SELECT * FROM trust_bundles ORDER BY version DESC LIMIT 1;

-- name: NextTrust :one
SELECT * FROM trust_bundles WHERE version > $1 ORDER BY version LIMIT 1;

-- name: InsertTrust :exec
INSERT INTO trust_bundles (version, payload, signature, key_id) VALUES ($1, $2, $3, $4);

-- name: SetTrustVersion :exec
UPDATE devices SET trust_version = $2 WHERE id = $1 AND trust_version <> $2;

-- name: TrustLag :one
-- Số máy đang hoạt động chưa theo kịp lần xoay khóa gần nhất, và số lệnh chờ còn ký bằng khóa cũ.
SELECT count(*)::bigint AS devices,
  count(*) FILTER (WHERE d.trust_version < sqlc.arg(version)::bigint)::bigint AS old_trust,
  count(*) FILTER (WHERE NOT EXISTS (SELECT 1 FROM device_certificates c
    WHERE c.device_id = d.id AND c.issuer_key_id = sqlc.arg(issuer)::bytea))::bigint AS old_certificate,
  count(*) FILTER (WHERE EXISTS (SELECT 1 FROM policy_bundles b
    WHERE b.version = d.policy_version AND b.key_id <> sqlc.arg(key_id)::text))::bigint AS old_policy,
  (SELECT count(*) FROM lock_commands c WHERE c.state IN ('PENDING', 'DELIVERED') AND c.expires_at > now()
    AND c.key_id <> sqlc.arg(key_id)::text)::bigint AS old_commands
FROM devices d WHERE d.enroll_state = 'active';
