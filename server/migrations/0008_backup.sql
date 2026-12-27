-- +goose Up
-- Hai loại báo động mới: có người dò mã, và sao lưu hỏng.
ALTER TABLE fleet_alerts DROP CONSTRAINT fleet_alerts_kind_check;
ALTER TABLE fleet_alerts ADD CONSTRAINT fleet_alerts_kind_check CHECK (kind IN ('breaker', 'anchor', 'outage', 'partition', 'probing', 'backup'));

-- Server tự sao lưu bằng pg_dump với chính tài khoản của nó. pg_dump đọc thẳng từng phân vùng nên phải được đọc;
-- ghi, sửa, xóa vẫn chỉ đi qua bảng cha.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION ensure_audit_partitions(months_ahead int) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  parent text;
  m date;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtext('ensure_audit_partitions'));
  FOREACH parent IN ARRAY ARRAY['audit_logs_security', 'audit_logs_web'] LOOP
    FOR i IN 0..least(months_ahead, 24) LOOP
      m := (date_trunc('month', now() AT TIME ZONE 'UTC') + make_interval(months => i))::date;
      EXECUTE format('CREATE TABLE IF NOT EXISTS %I PARTITION OF %I FOR VALUES FROM (%L) TO (%L)',
        parent || to_char(m, '_YYYY_MM'), parent, m || ' 00:00:00Z',
        (m + interval '1 month')::date || ' 00:00:00Z');
      EXECUTE format('GRANT SELECT ON %I TO dlp_app', parent || to_char(m, '_YYYY_MM'));
    END LOOP;
  END LOOP;
END $$;
-- +goose StatementEnd
GRANT SELECT ON ALL TABLES IN SCHEMA public TO dlp_app;
GRANT SELECT ON ALL SEQUENCES IN SCHEMA public TO dlp_app;
