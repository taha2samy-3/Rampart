-- +goose Up
-- expand-safe: removes privileges nothing uses; the server reaches finding_event and audit_event only through the parents, whose privileges and forced policies are unchanged (D4, D191).

-- 00001 created the first monthly partitions and the default partitions of finding_event and audit_event before
-- its GRANT ... ON ALL TABLES, so the runtime roles could read and write a partition by name. A partition has no
-- row-level security of its own: PostgreSQL applies the parent's policies only to a query that names the parent.
-- A direct query on finding_event_default would have bypassed tenant isolation. The runtime roles lose every
-- privilege on every partition; MaintainPartitions does the same for each month it creates. The owner keeps its
-- access: retention drops months and trims the default partitions as the owner.
-- +goose StatementBegin
DO $$
DECLARE
    part TEXT;
BEGIN
    FOR part IN SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
                WHERE i.inhparent IN ('finding_event'::regclass, 'audit_event'::regclass) LOOP
        EXECUTE format('REVOKE ALL ON %I FROM rampart_app, rampart_system, rampart_ro', part);
    END LOOP;
EXCEPTION WHEN undefined_object THEN
    NULL;
END $$;
-- +goose StatementEnd

-- +goose Down
-- Nothing is given back: direct access to a partition was never meant to exist.
SELECT 1;
