CREATE TABLE IF NOT EXISTS ax_schema_migrations (
  schema_namespace   TEXT NOT NULL,
  package_name       TEXT NOT NULL,
  dialect            TEXT NOT NULL CHECK (dialect IN ('pg19', 'sqlite3mc')),
  version            TEXT NOT NULL,
  sha256             TEXT NOT NULL,
  rendered_sha256    TEXT NOT NULL,
  owner_runtime      TEXT NOT NULL CHECK (owner_runtime IN ('php', 'rust', 'shared_read')),
  min_reader_version TEXT NOT NULL,
  min_writer_version TEXT NOT NULL,
  adoption_source    TEXT,
  applied_at         TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (schema_namespace, package_name, dialect, version)
) STRICT;

CREATE TABLE IF NOT EXISTS ax_schema_prefixes (
  schema_namespace TEXT NOT NULL,
  package_name TEXT NOT NULL,
  prefix TEXT NOT NULL,
  PRIMARY KEY (schema_namespace, prefix)
) STRICT;
