# Selected Redis/Valkey only. No raw CLI output leaves the container except a
# successful RDB on the private dump stream. stdin contains one credential line.
set +x
IFS= read -r auth || exit 21
merge() {
    test -n "$1" || return 0
    test -z "$auth" || test "$auth" = "$1" || exit 21
    auth=$1
}
merge "${REDIS_PASSWORD:-}"
merge "${VALKEY_PASSWORD:-}"
for f in "${REDIS_PASSWORD_FILE:-}" "${VALKEY_PASSWORD_FILE:-}"; do
    if test -n "$f"; then
        test -f "$f" && test -r "$f" || exit 21
        v=$(cat -- "$f") || exit 21
        test -n "$v" || exit 21
        merge "$v"
    fi
done
# No inherited implicit CLI identity, URI, -a or --pass arguments.
unset REDISCLI_AUTH VALKEYCLI_AUTH
if test -n "$auth"; then
    export REDISCLI_AUTH="$auth" VALKEYCLI_AUTH="$auth"
fi
client=redis-cli
if command -v valkey-cli >/dev/null 2>&1; then client=valkey-cli; fi
command -v "$client" >/dev/null 2>&1 || exit 23
cli() { "$client" --raw "$@" 2>&1; }
ping=$(cli PING) || :
if test "$1" = target; then
    n=0
    while test "$ping" != PONG; do
        case "$ping" in *NOAUTH*|*WRONGPASS*|*'AUTH failed'*) exit 21;; esac
        n=$((n+1)); test "$n" -lt 60 || exit 24
        sleep 2; ping=$(cli PING) || :
    done
fi
test "$ping" = PONG || exit 21
# Each read has a strict expected shape; CLI may exit 0 for a Redis error.
for pair in appendonly:no dbfilename:dump.rdb dir:/data; do
    key=${pair%%:*}; expected=${pair#*:}
    actual=$(cli CONFIG GET "$key") || exit 23
    test "$actual" = "$(printf '%s\n%s' "$key" "$expected")" || exit 22
done
test "$(cli CONFIG GET aclfile)" = aclfile || exit 22
test "$(cli ACL USERS)" = default || exit 22
test "$(cli ACL DRYRUN default BGSAVE)" = OK || exit 23
mode=$(cli INFO server | tr -d '\r' | awk -F: '$1=="redis_mode" || $1=="server_mode" {print $2; exit}')
test "$mode" = standalone || exit 22
repl=$(cli INFO replication | tr -d '\r')
printf '%s\n' "$repl" | grep -qx 'role:master' || exit 22
printf '%s\n' "$repl" | grep -Eq '^connected_(slaves|replicas):0$' || exit 22
test "$1" = dump || exit 0

info() { cli INFO persistence | tr -d '\r'; }
field() { printf '%s\n' "$1" | awk -F: -v key="$2" '$1==key {print $2}'; }
n=0
while :; do
    data=$(info)
    test "$(field "$data" rdb_bgsave_in_progress)" = 0 && break
    n=$((n+1)); test "$n" -lt 240; sleep 1
done
previous=$(cli LASTSAVE)
case "$previous" in ''|*[!0-9]*) exit 23;; esac
while test "$(date +%s)" -le "$previous"; do
    n=$((n+1)); test "$n" -lt 245; sleep 1
done
test "$(cli BGSAVE)" = 'Background saving started' || exit 23
n=0
while :; do
    data=$(info)
    if test "$(field "$data" rdb_bgsave_in_progress)" = 0; then
        test "$(field "$data" rdb_last_bgsave_status)" = ok
        test "$(cli LASTSAVE)" -gt "$previous"
        break
    fi
    n=$((n+1)); test "$n" -lt 600; sleep 1
done
exec cat /data/dump.rdb
