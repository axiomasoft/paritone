CREATE OR REPLACE FUNCTION ax_schema_fingerprint(p_schema TEXT, p_prefixes TEXT[])
RETURNS TEXT LANGUAGE sql STABLE STRICT
SET search_path = pg_catalog
SET timezone = 'UTC'
SET datestyle = 'ISO, YMD'
AS $$
WITH rel AS (
    SELECT c.* FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = p_schema AND c.relkind IN ('r','p','v','m','S','f')
      AND EXISTS (SELECT FROM unnest(p_prefixes) p WHERE starts_with(c.relname, p))
), routines AS (
    SELECT pr.oid, pr.proacl, pr.proowner, pr.proname,
           pg_get_function_identity_arguments(pr.oid) AS args,
           pg_get_functiondef(pr.oid) AS definition
    FROM pg_proc pr JOIN pg_namespace n ON n.oid = pr.pronamespace
    WHERE n.nspname = p_schema AND pr.prokind IN ('f','p','w')
      AND EXISTS (SELECT FROM unnest(p_prefixes) p WHERE starts_with(pr.proname, p))
), grants AS (
    SELECT jsonb_build_array('relation',relname) AS target, relacl AS acl FROM rel
    UNION ALL SELECT jsonb_build_array('column',relname,attname), attacl
      FROM rel JOIN pg_attribute a ON attrelid = rel.oid
    UNION ALL SELECT jsonb_build_array('routine',proname,args), proacl FROM routines
    UNION ALL SELECT jsonb_build_array('schema',nspname), nspacl FROM pg_namespace WHERE nspname = p_schema
), facts(item) AS (
    SELECT jsonb_build_array('relation',relname,relkind,pg_get_userbyid(relowner),
        relrowsecurity,relforcerowsecurity,relpersistence,reloptions,relacl IS NULL,
        CASE WHEN relkind IN ('v','m') THEN pg_get_viewdef(oid) END,
        pg_get_expr(relpartbound,oid),pg_get_partkeydef(oid)) FROM rel
    UNION ALL SELECT jsonb_build_array('column',relname,attnum,attname,
        format_type(atttypid,atttypmod),attnotnull,attidentity,attgenerated,
        attcollation::regcollation::text,pg_get_expr(adbin,adrelid))
      FROM rel JOIN pg_attribute a ON attrelid = rel.oid
      LEFT JOIN pg_attrdef ON adrelid = attrelid AND adnum = attnum
      WHERE attnum > 0 AND NOT attisdropped
    UNION ALL SELECT jsonb_build_array('constraint',relname,conname,contype,
        pg_get_constraintdef(k.oid),convalidated) FROM rel JOIN pg_constraint k ON conrelid = rel.oid
    UNION ALL SELECT jsonb_build_array('index',relname,pg_get_indexdef(indexrelid),indisvalid)
      FROM rel JOIN pg_index ON indrelid = rel.oid
    UNION ALL SELECT jsonb_build_array('policy',relname,polname,polcmd,polpermissive,
        ARRAY(SELECT CASE WHEN r=0 THEN 'PUBLIC' ELSE pg_get_userbyid(r) END
              FROM unnest(polroles) r ORDER BY 1),
        pg_get_expr(polqual,polrelid),pg_get_expr(polwithcheck,polrelid))
      FROM rel JOIN pg_policy ON polrelid = rel.oid
    UNION ALL SELECT jsonb_build_array('trigger',relname,tgenabled,pg_get_triggerdef(t.oid))
      FROM rel JOIN pg_trigger t ON tgrelid = rel.oid WHERE NOT tgisinternal
    UNION ALL SELECT jsonb_build_array('routine',definition,pg_get_userbyid(proowner),proacl IS NULL)
      FROM routines
    UNION ALL SELECT jsonb_build_array('grant',target,pg_get_userbyid(grantor),
        CASE WHEN grantee=0 THEN 'PUBLIC' ELSE pg_get_userbyid(grantee) END,
        privilege_type,is_grantable) FROM grants CROSS JOIN LATERAL aclexplode(acl)
    UNION ALL SELECT jsonb_build_array('extension',extname,extversion) FROM pg_extension
)
SELECT encode(sha256(convert_to(coalesce(string_agg(item::text, E'\n'
    ORDER BY item::text COLLATE "C"), ''), 'UTF8')), 'hex') FROM facts
$$;
