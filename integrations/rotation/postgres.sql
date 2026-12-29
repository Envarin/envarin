-- Install once in the customer database as a trusted provisioning role.
-- No automatic migration and no application privileges on this schema.
BEGIN;
CREATE SCHEMA envarin_rotation;
REVOKE ALL ON SCHEMA envarin_rotation FROM PUBLIC;
CREATE TABLE envarin_rotation.pair (
    binding uuid PRIMARY KEY,
    slot_a name NOT NULL,
    slot_b name NOT NULL CHECK (slot_a <> slot_b),
    active name NOT NULL CHECK (active IN (slot_a,slot_b)),
    version uuid NOT NULL,
    activated bigint NOT NULL CHECK (activated > 0),
    cycle uuid,
    previous uuid,
    candidate uuid,
    prepared bigint,
    material bytea,
    CHECK ((cycle IS NULL AND previous IS NULL AND candidate IS NULL AND prepared IS NULL AND material IS NULL)
        OR (cycle IS NOT NULL AND previous IS NOT NULL AND candidate IS NOT NULL AND prepared IS NOT NULL
            AND material IS NOT NULL AND previous <> candidate AND version IN (previous,candidate)))
);

-- Give each operator access to one binding. The login role needs no CREATEROLE.
CREATE TABLE envarin_rotation.operator (
    principal name PRIMARY KEY,
    binding uuid NOT NULL REFERENCES envarin_rotation.pair
);

CREATE FUNCTION envarin_rotation.step(op text, id uuid, job uuid, old_id uuid,
    new_id uuid, verifier text, sealed bytea)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    r envarin_rotation.pair;
    next_role name;
    overlap boolean;
    now_s bigint := floor(extract(epoch FROM clock_timestamp()));
BEGIN
    IF NOT EXISTS (SELECT FROM envarin_rotation.operator
                   WHERE principal=session_user AND binding=id) THEN
        RAISE EXCEPTION 'unassigned operator';
    END IF;
    SELECT * INTO STRICT r FROM envarin_rotation.pair WHERE binding=id FOR UPDATE;
    IF session_user IN (r.slot_a,r.slot_b) OR EXISTS (
        SELECT FROM envarin_rotation.pair WHERE binding<>id AND
          (slot_a IN (r.slot_a,r.slot_b) OR slot_b IN (r.slot_a,r.slot_b))
    ) THEN RAISE EXCEPTION 'overlapping role assignments'; END IF;
    next_role := CASE WHEN r.active=r.slot_a THEN r.slot_b ELSE r.slot_a END;
    overlap := r.cycle IS NOT NULL AND r.version=r.previous;

    -- Refuse unmanaged changes to login state, missing roles and privileged slots.
    IF (SELECT count(*) FROM pg_roles WHERE rolname IN (r.slot_a,r.slot_b)
        AND NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls)
        AND rolvaliduntil IS NULL AND rolcanlogin=(rolname=r.active OR overlap)) <> 2 THEN
        RAISE EXCEPTION 'role drift';
    END IF;
    IF op='inspect' THEN
        RETURN jsonb_build_object('version',r.version,'activated',r.activated,
            'status','active','overlap',true,'pending',overlap);
    END IF;
    IF job IS NULL OR old_id IS NULL THEN RAISE EXCEPTION 'missing cycle'; END IF;
    IF op='prepare' THEN
        IF r.version<>old_id THEN RAISE EXCEPTION 'stale version'; END IF;
        IF NOT overlap THEN
            IF r.cycle=job OR new_id IS NULL OR new_id=old_id OR sealed IS NULL
                OR verifier IS NULL OR verifier NOT LIKE 'SCRAM-SHA-256$%'
                OR EXISTS (SELECT FROM pg_stat_activity WHERE usename=next_role) THEN
                RAISE EXCEPTION 'invalid preparation';
            END IF;
            EXECUTE format('ALTER ROLE %I LOGIN PASSWORD %L',next_role,verifier);
            UPDATE envarin_rotation.pair SET cycle=job,previous=old_id,candidate=new_id,
                prepared=now_s,material=sealed WHERE binding=id RETURNING * INTO r;
        END IF;
        IF r.cycle<>job THEN RAISE EXCEPTION 'another cycle is pending'; END IF;
        RETURN jsonb_build_object('version',r.candidate,'previous_status','active','status','active');
    END IF;
    IF r.cycle IS DISTINCT FROM job OR r.previous IS DISTINCT FROM old_id OR
        r.candidate IS DISTINCT FROM new_id THEN RAISE EXCEPTION 'pair mismatch'; END IF;
    IF (op='delivery' AND overlap) OR op='observation' THEN
        RETURN jsonb_build_object('username',CASE WHEN overlap THEN next_role ELSE r.active END,
                                  'previous_user',CASE WHEN overlap THEN r.active ELSE next_role END,
                                  'material',encode(r.material,'hex'));
    ELSIF op='retire' THEN
        IF overlap THEN
            EXECUTE format('ALTER ROLE %I NOLOGIN PASSWORD NULL',r.active);
            UPDATE envarin_rotation.pair SET active=next_role,version=candidate,
                activated=prepared WHERE binding=id;
        END IF;
        RETURN jsonb_build_object('accepted',true);
    ELSIF op='verify' THEN
        RETURN jsonb_build_object('status','active','previous_status',
            CASE WHEN overlap THEN 'active'
                 WHEN EXISTS (SELECT FROM pg_stat_activity WHERE usename=next_role) THEN 'draining'
                 ELSE 'revoked' END);
    END IF;
    RAISE EXCEPTION 'unsupported operation';
END $$;
REVOKE ALL ON FUNCTION envarin_rotation.step FROM PUBLIC;
COMMIT;
