# Included ONLY by two-hosts.sh with disposable Docker-in-Docker servers.
export XDG_CONFIG_HOME="$ROOT/config" DOCKSHIFT_CI_SCREENSHOTS="$(pwd)/.tui-captures"
# Reproduce the actual operator's permissive group-write umask. The utility
# must allocate private state even under this umask, not require a workaround.
umask 0002
ui(){ python3 tests/ci/tui-smoke.py "$BIN" "$@"; }
state(){ sourcecmd 'docker inspect -f "{{.Id}} {{.State.Running}} {{.State.StartedAt}}" "$(docker compose ps -q app)"'; }
before=$(state)
ssh target 'mkdir -m700 /srv/demo; touch /srv/demo/keep'
ui --express-block
ssh target 'test -f /srv/demo/keep; rm /srv/demo/keep; rmdir /srv/demo'
test "$before" = "$(state)"
# Reproduce the prior rc.6 shared state-root directory. Reject before
# downtime and preserve its permissions; only an operator may repair it.
mkdir -m700 "$XDG_STATE_HOME"; mkdir -m775 "$XDG_STATE_HOME/dockshift"
ui --express-block; test "$before" = "$(state)"
test "$(stat -c %a "$XDG_STATE_HOME/dockshift")" = 775
test ! -e "$XDG_STATE_HOME/dockshift/jobs"
if "$BIN" jobs > "$ROOT/permissions.log" 2>&1; then exit 1; fi
grep -q 'group/other writable (mode 0775)' "$ROOT/permissions.log"
test "$(stat -c %a "$XDG_STATE_HOME/dockshift")" = 775
rmdir "$XDG_STATE_HOME/dockshift"
# Local symlink rejection is also before downtime.
mkdir -m700 "$XDG_STATE_HOME/dockshift"; mkdir -m700 "$ROOT/alternate"
ln -s "$ROOT/alternate" "$XDG_STATE_HOME/dockshift/backups"
ui --express-block; test "$before" = "$(state)"; unlink "$XDG_STATE_HOME/dockshift/backups"
# Start real migration with no pre-created state. All components will be
# made by DockShift itself with mode 0700, even under umask 0002.
rmdir "$XDG_STATE_HOME/dockshift" "$XDG_STATE_HOME"
# Truncated local backup: no target created, original project brought back.
touch "$HOME/truncate";ui --express-fail;rm "$HOME/truncate"
for d in "$XDG_STATE_HOME" "$XDG_STATE_HOME/dockshift" "$XDG_STATE_HOME/dockshift/jobs" "$XDG_STATE_HOME/dockshift/backups";do
  test "$(stat -c %a "$d")" = 700
done
ssh target 'test ! -e /srv/demo'
state | grep -q ' true '
# Kill while obtaining the local backup. Tampering with a same-name receipt
# must prevent resuming or starting the business stack; don't delete evidence.
touch "$HOME/kill-window";ui --express-kill;rm "$HOME/kill-window"
op=$("$BIN" jobs|jq -r '.[]|select(.phase=="frozen")|.id')
test -n "$op"; jobs="$XDG_STATE_HOME/dockshift/jobs"
dir=$(jq -r .express_backup "$jobs/$op.json")
name=$(jq -r '.snapshots[0].artifact' "$jobs/$op.json"); (umask 077; printf damaged > "$dir/$name")
if "$BIN" recover "$op" --yes > "$ROOT/recover.out" 2>&1;then exit 1;fi
grep -q 'backup size\|backup checksum' "$ROOT/recover.out"
test "$(cat "$dir/$name")" = damaged
"$BIN" recover "$op" --rollback --yes >/dev/null
test -f "$dir/$name";ssh target 'test ! -e /srv/demo'
# Clean success through the actual default no-subcommand TUI, no manual gates.
DOCKSHIFT_CI_DROP_APPLY_PREFLIGHT=1 ui --express
test -f "$HOME/preflight-dropped";test -f "$HOME/preflight-fresh";test ! -e "$HOME/drop-preflight"
op=$("$BIN" jobs|jq -r '.[]|select(.phase=="committed" and .express)|.id');test -n "$op"
j="$jobs/$op.json";backup=$(jq -r .express_backup "$j")
test "$(stat -c %a "$backup")" = 700
test -s "$backup/RESTORE-CHECK.txt";test -s "$backup/manifest.json"
(cd "$backup";sha256sum -c SHA256SUMS)
test -z "$(find "$backup" -type f -perm /0077)"
if "$BIN" recover "$op" --rollback --yes;then exit 1;fi
sourcecmd 'test -z "$(docker compose ps -q)"'
ssh target 'test -z "$(docker ps -aq --filter label=io.dockshift.rehearsal)"'
test "$(ssh target 'cd /srv/demo && docker compose exec -T db psql -U postgres -Atc "select v from sentinel"')" = 42
export EXPRESS_TARGET_DIR=/srv/demo
python3 tests/ci/redis-case.py verify "$ROOT" "$BIN"
# Independently restore from controller files, after both remote stages vanished.
mkdir -m700 "$ROOT/files" "$ROOT/vol"
tar -xzf "$backup/project-files.tgz" -C "$ROOT/files";test "$(cat "$ROOT/files/code/note")" = hello-fixture
test "$(sqlite3 "$ROOT/files/code/ledger.sqlite" 'select v from t')" = 42
tar -xzf "$backup/vol-demo_assets.tgz" -C "$ROOT/vol";grep -qx 'assetdata' "$ROOT/vol/probe"
ssh target 'docker run --network none --name ci-restore-pg -d -e POSTGRES_HOST_AUTH_METHOD=trust postgres:16-alpine >/dev/null; until docker exec ci-restore-pg pg_isready -q -h 127.0.0.1;do sleep 1;done;docker exec -i ci-restore-pg pg_restore --exit-on-error --no-owner -U postgres -d postgres' < "$backup/db.dump"
test "$(ssh target 'docker exec ci-restore-pg psql -U postgres -Atc "SELECT v FROM sentinel"')" = 42
ssh target 'umask 077; cat > /tmp/ci-restore.rdb;docker create --network none --name ci-restore-rdb redis:7-alpine >/dev/null;docker cp /tmp/ci-restore.rdb ci-restore-rdb:/data/dump.rdb;docker start ci-restore-rdb >/dev/null; until test "$(docker exec ci-restore-rdb redis-cli ping)" = PONG;do sleep 1;done;docker exec ci-restore-rdb redis-cli --raw get sentinel' < "$backup/cache.dump" > "$ROOT/rdb-proof"
python3 - "$ROOT/rdb-proof" <<'PY'
import pathlib,sys
assert pathlib.Path(sys.argv[1]).read_bytes()==b"\x00\xff dockshift\r\n"+bytes(range(256))+b"\n"
PY
ssh target 'docker rm -fv ci-restore-rdb ci-restore-pg >/dev/null; rm /tmp/ci-restore.rdb'
echo "PASS Express: target conflict; shared 0775 root rejected without chmod; fresh state under umask 0002; symlink; SSH 255 read-only fallback; truncated stream; SIGKILL/tamper/fail-closed rollback; real local restore; unrelated target untouched"
