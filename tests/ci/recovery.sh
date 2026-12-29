#!/usr/bin/env bash
# Sourced by the disposable two-host fixture only; fault injection never enters production code.
set -Eeuo pipefail
export DOCKSHIFT_CI_FAULT="$ROOT/fault"
export DOCKSHIFT_CI_GATE="$ROOT/gate"
cat > "$ROOT/bin/ssh" <<'SSH'
#!/bin/bash
args=(-F "$HOME/.ssh/config" -o "UserKnownHostsFile=$HOME/.ssh/known_hosts" "$@")
case "$*" in
  *'tail -c'*'project-files.tgz'*)
    if test -f "$DOCKSHIFT_CI_FAULT";then
      how=$(cat "$DOCKSHIFT_CI_FAULT")
      case "$how" in
        break)
          rm "$DOCKSHIFT_CI_FAULT"
          /usr/bin/ssh "${args[@]}" | head -c 262144
          exit 255;;
        stall)
          rm "$DOCKSHIFT_CI_FAULT"
          /usr/bin/ssh "${args[@]}" | { head -c 262144; touch "$DOCKSHIFT_CI_GATE";sleep 8;cat; }
          exit $?;;
      esac
    fi;;
  *'create'*'--build'*)
    if test -f "$DOCKSHIFT_CI_FAULT" && test "$(cat "$DOCKSHIFT_CI_FAULT")" = applying;then
      rm "$DOCKSHIFT_CI_FAULT"
      /usr/bin/ssh "${args[@]}" || exit $?
      touch "$DOCKSHIFT_CI_GATE";sleep 8;exit 0
    fi;;
esac
exec /usr/bin/ssh "${args[@]}"
SSH
ssh source 'dd if=/dev/urandom of=/srv/demo/code/large.bin bs=1048576 count=4 2>/dev/null'
expected=$(ssh source 'sha256sum /srv/demo/code/large.bin' | cut -d' ' -f1)
base=(migrate --from source --to target --project demo --destination /srv/moved)
jobid(){ jq -r '.[]|select(.phase=="frozen" or .phase=="applying")|.id' < <("$BIN" jobs); }
jobpath(){ printf '%s/dockshift/jobs/%s.json' "$XDG_STATE_HOME" "$1"; }
assert_phase(){ jq -e --arg p "$2" '.phase==$p' "$(jobpath "$1")" >/dev/null; }
wait_gate(){ for x in {1..300};do test ! -f "$DOCKSHIFT_CI_GATE" || return 0; sleep .1;done; echo "fault gate not reached";exit 1; }
break_once(){
  printf break > "$DOCKSHIFT_CI_FAULT"
  if "$BIN" "${base[@]}" --yes > "$ROOT/break.log" 2>&1;then echo expected interrupted transfer;exit 1;fi
  grep -F 'frozen snapshots retained' "$ROOT/break.log"
  op=$(jobid);assert_phase "$op" frozen
  ssh target "test \"\$(stat -c %s /srv/.dockshift-job-$op/project-files.tgz)\" -eq 262144"
}
restore_source(){
  "$BIN" recover "$op" --rollback --yes | jq -e '.phase=="rolled_back"'
  "$BIN" recover "$op" --rollback --yes | jq -e '.phase=="rolled_back"'
  sourcecmd 'docker compose exec -T app test -f /assets/probe'
  ssh target 'set -e;test ! -e /srv/moved; test -z "$(docker ps -aq --filter label=com.docker.compose.project=demo)";test ! -e /tmp/dockshift-lock-demo'
}
# Corrupt a partial transfer and verify refusal. Journal stays frozen;
# explicit rollback restores the original project and removes only owned staging.
break_once
ssh target "printf X | dd of=/srv/.dockshift-job-$op/project-files.tgz bs=1 seek=0 conv=notrunc 2>/dev/null"
if "$BIN" recover "$op" --yes > "$ROOT/corrupt.log" 2>&1;then exit 1;fi
grep -F 'partial snapshot checksum mismatch' "$ROOT/corrupt.log"
assert_phase "$op" frozen;restore_source
# A restarted source invalidates the frozen generation even if it is stopped again.
break_once
sourcecmd 'docker compose start;docker compose stop'
if "$BIN" recover "$op" --yes > "$ROOT/stale.log" 2>&1;then exit 1;fi
grep -F 'source was restarted' "$ROOT/stale.log"
restore_source
# SIGKILL while target resource creation is ambiguous. Explicit rollback only.
printf applying > "$DOCKSHIFT_CI_FAULT";rm -f "$DOCKSHIFT_CI_GATE"
"$BIN" "${base[@]}" --yes > "$ROOT/apply.log" 2>&1 & pid=$!
wait_gate;op=$(jobid);assert_phase "$op" applying
kill -KILL "$pid";wait "$pid" || :
if "$BIN" recover "$op" --yes > "$ROOT/ambiguous.log" 2>&1;then exit 1;fi
grep -F 'safe resume requires' "$ROOT/ambiguous.log"
sleep 9;restore_source
# SIGKILL during a genuinely partial SSH transfer. A concurrent recovery
# attempt while the original is alive must refuse its local operation lock.
break_once
if "$BIN" "${base[@]}" --yes > "$ROOT/concurrent-fresh.log" 2>&1;then echo "unexpected concurrent migration";exit 1;fi
printf stall > "$DOCKSHIFT_CI_FAULT";rm -f "$DOCKSHIFT_CI_GATE"
"$BIN" recover "$op" --yes > "$ROOT/kill.log" 2>&1 & pid=$!
wait_gate;op=$(jobid);assert_phase "$op" frozen
if "$BIN" recover "$op" --yes > "$ROOT/concurrent.log" 2>&1;then exit 1;fi
grep -F 'already active' "$ROOT/concurrent.log"
kill -KILL "$pid";wait "$pid" || :
sleep 10
ssh target "test \"\$(stat -c %s /srv/.dockshift-job-$op/project-files.tgz)\" -gt 0"
"$BIN" recover "$op" --yes > "$ROOT/resume.json"
jq -e '.phase=="committed"' "$ROOT/resume.json"
jq -e '.events|any(test("reused [1-9][0-9]* bytes"))' "$(jobpath "$op")"
"$BIN" recover "$op" --yes > "$ROOT/repeat.json";cmp "$ROOT/resume.json" "$ROOT/repeat.json"
test "$(targetcmd 'sha256sum code/large.bin' | cut -d' ' -f1)" = "$expected"
targetcmd 'docker compose exec -T app grep -Fx assetdata /assets/probe'
sourcecmd 'test -z "$(docker compose ps -q)"'
if grep -R fixture-redaction-marker "$XDG_STATE_HOME";then exit 1;fi
echo "PASS recovery: transport interruption, corrupted prefix, stale source, SIGKILL during apply/transfer, local exclusion, exact resume, repeated recovery"
