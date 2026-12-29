# Read-only, from inside the existing source container. Never print DB names,
# owners or credentials. pg_dump covers one database, not an entire cluster.
value(){ if test -n "$2"; then cat -- "$2"; else printf '%s' "$1"; fi; }
u=$(value "${POSTGRES_USER:-}" "${POSTGRES_USER_FILE:-}"); u=${u:-postgres}
d=$(value "${POSTGRES_DB:-}" "${POSTGRES_DB_FILE:-}"); d=${d:-$u}
export PGPASSWORD=$(value "${POSTGRES_PASSWORD:-}" "${POSTGRES_PASSWORD_FILE:-}")
query(){ psql -X -v ON_ERROR_STOP=1 -At -U "$u" --dbname "$1" -c "$2"; }
test "$(query "$d" "SELECT current_setting('server_version_num')::integer / 10000")" = 16
test "$(query "$d" "SELECT count(*) FROM pg_database WHERE NOT datistemplate AND datname NOT IN (current_database(),'postgres')")" = 0
test "$(query "$d" "SELECT count(*) FROM pg_roles WHERE rolname !~ '^pg_' AND rolname <> current_user")" = 0
test "$(query "$d" "SELECT count(*) FROM pg_tablespace WHERE spcname NOT IN ('pg_default','pg_global')")" = 0
test "$(query "$d" "SELECT count(*) FROM pg_replication_slots")" = 0
test "$(query "$d" "SELECT pg_is_in_recovery()")" = f
if test "$d" != postgres; then
 test "$(query postgres "SELECT count(*) FROM pg_namespace WHERE nspname NOT IN ('public','information_schema') AND nspname !~ '^pg_'")" = 0
 test "$(query postgres "SELECT count(*) FROM pg_class WHERE relnamespace='public'::regnamespace")" = 0
 test "$(query postgres "SELECT count(*) FROM pg_largeobject_metadata")" = 0
fi
