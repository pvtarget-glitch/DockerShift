# Isolated test of resuming a verified controller backup and failing after
# business startup. Never executed on a configured/user project.
export XDG_CONFIG_HOME="$ROOT/config"
sourcecmd "sed -i '/    command:/a\\    healthcheck: {test: [\"CMD\", \"test\", \"-f\", \"/etc/source-only\"], interval: 1s, retries: 1}' compose.yaml"
sourcecmd 'docker compose up -d; docker compose exec -T app touch /etc/source-only; until test "$(docker inspect -f "{{.State.Health.Status}}" "$(docker compose ps -q app)")" = healthy;do sleep 1;done'
touch "$HOME/kill-window"
python3 tests/ci/tui-smoke.py "$BIN" --express-kill
rm "$HOME/kill-window"
op=$("$BIN" jobs|jq -r '.[]|select(.phase=="frozen" and .express)|.id');test -n "$op"
j="$XDG_STATE_HOME/dockshift/jobs/$op.json";backup=$(jq -r .express_backup "$j")
if "$BIN" recover "$op" --yes > "$ROOT/failed.log" 2>&1;then echo expected target-only health failure;exit 1;fi
grep 'target startup may have accepted writes' "$ROOT/failed.log"
jq -e '.express_target_start_attempted and .phase=="applying" and (.transferred|length)==2' "$j"
(cd "$backup";sha256sum -c SHA256SUMS);test -s "$backup/RESTORE-CHECK.txt"
sourcecmd 'test -z "$(docker compose ps -q)"'
ssh target 'cd /srv/demo;docker compose exec -T app grep -Fx assetdata /assets/probe'
if "$BIN" recover "$op" --rollback --yes;then echo destructive rollback allowed;exit 1;fi
sourcecmd 'test -z "$(docker compose ps -q)"'
echo "PASS Express plain application: SIGKILL, safe resume through full local backup, failed target health, target data retained and source not restarted."
