#!/usr/bin/env bash
# Disposable, ephemeral, nested engines ONLY. Never operate on a production Docker context.
set -Eeuo pipefail
case "${1:-}" in postgres-redis|mariadb|mysql-valkey|mongo|hot-direct-rollback|recovery|express|express-recovery|express-web|express-web-rollback|guided-post-start-retention) suite=$1;; *) exit 2;; esac
express=0; web_fixture=0
if test "$suite" = express;then express=1;suite=postgres-redis
elif test "$suite" = express-recovery;then express=2;suite=guided-post-start-retention
elif test "$suite" = express-web;then express=3;web_fixture=1;suite=postgres-redis
elif test "$suite" = express-web-rollback;then express=4;web_fixture=1;suite=postgres-redis
fi
BIN="$(pwd)/target/debug/dockshift"
ROOT=$(mktemp -d)
prefix="dockshift-ci-${GITHUB_RUN_ID:-local}-$$"
a="$prefix-a"; b="$prefix-b"; net="$prefix-net"; img="$prefix-image"
export HOME="$ROOT/home"; export XDG_STATE_HOME="$ROOT/state"; mkdir -m700 -p "$HOME/.ssh"
mkdir -p "$ROOT/bin"
cat > "$ROOT/bin/ssh" <<'SSH'
#!/bin/sh
# Faults only inside the disposable nested test. Exercise fresh SSH fallback
# specifically for the read-only Docker identity probe, not any mutation.
case "$*" in *"ControlMaster=auto"*"-- target "*"docker context inspect"*)
  if test -f "$HOME/drop-preflight"; then
    rm "$HOME/drop-preflight"; touch "$HOME/preflight-dropped"
    echo RAW_SSH_SENTINEL >&2; exit 255
  fi;;
esac
case "$*" in *"ControlPath=none"*"-- target "*"docker context inspect"*)
  if test -f "$HOME/preflight-dropped"; then touch "$HOME/preflight-fresh"; fi;;
esac
# Match the private backup
# stream, not plan SSH calls, source staging writes, or transfers.
case "$*" in *"exec cat -- "*)
  if test -f "$HOME/kill-window";then sleep 120;fi
  if test -f "$HOME/truncate";then printf cut;exit 0;fi;;
esac
exec /usr/bin/ssh -F "$HOME/.ssh/config" -o "UserKnownHostsFile=$HOME/.ssh/known_hosts" "$@"
SSH
chmod 700 "$ROOT/bin/ssh"
export PATH="$ROOT/bin:$PATH"
trap 'if test "$?" -ne 0;then for f in "$ROOT"/{break,corrupt,stale,apply,ambiguous,kill,concurrent,failed}.log;do test ! -f "$f" || tail -50 "$f";done;fi; docker rm -fv "$a" "$b" >/dev/null 2>&1 || :; docker network rm "$net" >/dev/null 2>&1 || :; rm -rf "$ROOT"' EXIT
docker build -q --build-arg "WEB_TEST=$web_fixture" -t "$img" -f tests/ci/Dockerfile tests/ci
docker network create "$net" >/dev/null
if [[ "$suite" == postgres-redis || "$suite" == mariadb ]];then
  # Exact versions from the two-VPS acceptance, pinned to official release sums.
  mkdir -p "$ROOT/compose-versions"
  for pair in 'v2.32.1 ec81c40f138db0ca3aee71c2fffb0075636bea5a02109c75177f66e1b8f568b9' 'v5.8.1 cf2713394ca63900da5d00e0be12045634cea93a504e1ab2f2ae24eed7f2d359';do
    read -r v sha <<< "$pair"; f="$ROOT/compose-versions/$v"
    curl -fsSL --retry 3 "https://github.com/docker/compose/releases/download/$v/docker-compose-linux-x86_64" -o "$f"
    printf '%s  %s\n' "$sha" "$f" | sha256sum -c
    chmod 700 "$f"
    test "$("$f" version --short)" = "${v#v}"
  done
  if test "$suite" = postgres-redis;then
    python3 tests/ci/compose-versions.py "$ROOT/compose-versions/v2.32.1" "$ROOT/compose-versions/v5.8.1"
  fi
fi
ssh-keygen -q -t ed25519 -N '' -f "$HOME/.ssh/id_ed25519"
for n in "$a" "$b";do
  docker run -d --privileged --network "$net" --name "$n" -p 127.0.0.1::22 -e DOCKER_TLS_CERTDIR= "$img" dockerd --host=unix:///var/run/docker.sock --storage-driver=overlay2 >/dev/null
  docker exec "$n" sh -ec 'mkdir -m700 -p /root/.ssh; ssh-keygen -A; passwd -d root >/dev/null; /usr/sbin/sshd -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no -o PermitRootLogin=prohibit-password; mkdir -p /srv'
  docker exec -i "$n" sh -ec 'umask 077; cat > /root/.ssh/authorized_keys' < "$HOME/.ssh/id_ed25519.pub"
  if [[ "$suite" == postgres-redis || "$suite" == mariadb ]];then
    v=v2.32.1; if test "$n" = "$b";then v=v5.8.1;fi
    docker exec "$n" mkdir -p /root/.docker/cli-plugins
    docker cp "$ROOT/compose-versions/$v" "$n:/root/.docker/cli-plugins/docker-compose" >/dev/null
    docker exec "$n" chmod 700 /root/.docker/cli-plugins/docker-compose
    test "$(docker exec "$n" docker compose version --short)" = "${v#v}"
  fi
  port=$(docker port "$n" 22/tcp | cut -d: -f2)
  key=$(docker exec "$n" cat /etc/ssh/ssh_host_ed25519_key.pub)
  printf '[127.0.0.1]:%s %s\n' "$port" "$key" >> "$HOME/.ssh/known_hosts"
  alias=source; test "$n" = "$b" && alias=target
  printf 'Host %s\n HostName 127.0.0.1\n Port %s\n User root\n IdentityFile %s/.ssh/id_ed25519\n StrictHostKeyChecking yes\n' "$alias" "$port" "$HOME" >> "$HOME/.ssh/config"
  for i in {1..120}; do docker exec "$n" docker info >/dev/null 2>&1 && break; sleep 1; done
  ssh -o BatchMode=yes "$alias" 'docker info >/dev/null; docker compose version'
done
if test "$suite" = hot-direct-rollback; then
  # Only this disposable source gets a short-lived source->target key.
  docker exec "$a" ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/id_ed25519
  docker exec "$a" cat /root/.ssh/id_ed25519.pub | docker exec -i "$b" sh -c 'cat >> /root/.ssh/authorized_keys'
  key=$(docker exec "$b" cat /etc/ssh/ssh_host_ed25519_key.pub); printf '%s %s\n' "$b" "$key" | docker exec -i "$a" sh -c 'cat > /root/.ssh/known_hosts'
  printf 'Host target\n HostName %s\n User root\n' "$b" | docker exec -i "$a" sh -c 'cat > /root/.ssh/config'
fi
ssh source 'mkdir -p /srv/demo/code; echo hello-fixture > /srv/demo/code/note; echo APP_TOKEN=fixture-redaction-marker > /srv/demo/.env; sqlite3 /srv/demo/code/ledger.sqlite "create table t(v); insert into t values(42)"'
cat > "$ROOT/compose.yaml" <<'YAML'
services:
  app:
    image: alpine:3.21
    command: ["sh","-c","sleep infinity"]
    environment: { APP_TOKEN: "${APP_TOKEN}" }
    volumes: [assets:/assets, ./code:/code]
volumes:
  assets: {}
YAML
python3 - "$suite" "$ROOT/compose.yaml" <<'PY'
import sys
kind,path=sys.argv[1:]
dbs={'postgres-redis':{'db':('postgres:16-alpine','pg:/var/lib/postgresql/data','POSTGRES_PASSWORD: fixture-db'), 'cache':('redis:7-alpine','rdb:/data','')},'mariadb':{'db':('mariadb:11','mysql:/var/lib/mysql','MARIADB_ROOT_PASSWORD: fixture-db, MARIADB_DATABASE: demo'), 'cache':('redis:7-alpine','rdb:/data','')},'mongo':{'db':('mongo:7','mongo:/data/db','')},'mysql-valkey':{'db':('mysql:8.4','mysql:/var/lib/mysql','MYSQL_ROOT_PASSWORD: fixture-db, MYSQL_DATABASE: demo'), 'cache':('valkey/valkey:8-alpine','rdb:/data','')},'hot-direct-rollback':{},'recovery':{},'guided-post-start-retention':{}}[kind]
s=open(path).read()
for n,(im,m,env) in dbs.items():
 s=s.replace('\nvolumes:\n',f'\n  {n}:\n    image: {im}\n    volumes: [{m}]\n    environment: {{ {env} }}\nvolumes:\n'); s+=f'  {m.split(":")[0]}: {{}}\n'
open(path,'w').write(s)
PY
if [[ "$suite" == postgres-redis || "$suite" == mariadb ]];then
  python3 tests/ci/redis-case.py init "$ROOT" "$BIN"
  python3 - "$ROOT/compose.yaml" <<'PY'
import pathlib,sys
p=pathlib.Path(sys.argv[1]);s=p.read_text()
s=s.replace("    image: alpine:3.21","    build: ./app-build\n    image: dockshift-fixture-app:local",1)
s=s.replace("    image: redis:7-alpine", '    image: redis:7-alpine\n    command: ["redis-server", "--requirepass", "${DS_CACHE_PASS}", "--enable-protected-configs", "local"]')
p.write_text(s)
PY
  # Exercise explicit production filenames and a project-relative env_file.
  ssh source "mkdir -p /srv/demo/app-build /srv/demo/config; echo 'FROM alpine:3.21' > /srv/demo/app-build/Dockerfile; printf '%s\\n' 'COMPOSE_FILE=docker-compose.prod.yml' >> /srv/demo/.env; echo PRIVATE_FILE_SETTING=fixture-env-file > /srv/demo/config/app.env"
  sed -i '/    environment: { APP_TOKEN:/a\    env_file: [config/app.env]' "$ROOT/compose.yaml"
fi
if test "$suite" = postgres-redis;then
  sed -i '/sleep infinity/a\    ports: ["127.0.0.1:18089:80"]' "$ROOT/compose.yaml"
  if test "$web_fixture" = 0;then
  ssh source "mkdir -p /etc/nginx/conf.d /etc/caddy; printf '%s\\n' 'server {' 'server_name example.test;' 'location / {' 'proxy_pass http://127.0.0.1:18089;' '}' '}' > /etc/nginx/conf.d/demo.conf; printf '%s\\n' 'caddy.example.test {' ' reverse_proxy localhost:18089' '}' > /etc/caddy/Caddyfile; printf '%s\\n' 'server {' 'server_name unrelated.test;' 'location / {' 'proxy_pass http://127.0.0.1:9999;' '}' '}' > /etc/nginx/conf.d/unrelated.conf"
  else
    # In the web fixture app publishes a real HTTP service, not a sleeping
    # placeholder. The normal DB/volume and environment fixture remains.
    ssh source "printf '%s\n' 'RUN apk add --no-cache python3' >> /srv/demo/app-build/Dockerfile"
    sed -i 's/"sleep infinity"/"mkdir -p \/www; echo migrated-fixture > \/www\/index.html; exec python3 -m http.server 80 --bind 0.0.0.0 --directory \/www"/' "$ROOT/compose.yaml"
  fi
fi
compose_file=compose.yaml
if [[ "$suite" == postgres-redis || "$suite" == mariadb ]];then compose_file=docker-compose.prod.yml;fi
ssh source "cat > /srv/demo/$compose_file; cd /srv/demo;docker compose up -d" < "$ROOT/compose.yaml"
sourcecmd(){ ssh source "set -eu; cd /srv/demo; $1"; }
targetcmd(){ ssh target "set -eu; cd /srv/moved; export COMPOSE_PROJECT_NAME=demo; $1"; }
if test "$web_fixture" = 1;then
  sourcecmd 'n=0;until docker compose exec -T app python3 -c "import urllib.request;urllib.request.urlopen(\"http://127.0.0.1:80/\").read()" >/dev/null 2>&1;do n=$((n+1));if test "$n" -gt 30;then docker compose ps -a;docker compose logs --no-color app;exit 1;fi;sleep 1;done'
fi
sourcecmd 'docker compose exec -T app sh -c "echo assetdata > /assets/probe"'
case "$suite" in
postgres-redis) sourcecmd 'until docker compose exec -T db pg_isready -q -h 127.0.0.1; do sleep 1; done; docker compose exec -T db psql -U postgres -c "create table sentinel as select 42 as v"; true'; python3 tests/ci/redis-case.py seed "$ROOT" "$BIN";;
mysql-valkey) sourcecmd 'until docker compose exec -T db mysql --protocol=tcp -h 127.0.0.1 -uroot -pfixture-db -e "SELECT 1"; do sleep 1; done; docker compose exec -T db mysql --protocol=tcp -h 127.0.0.1 -uroot -pfixture-db demo -e "create table sentinel as select 42 as v"; docker compose exec -T cache valkey-cli set sentinel forty-two';;
mariadb) sourcecmd 'until docker compose exec -T db mariadb --protocol=tcp -h 127.0.0.1 -uroot -pfixture-db -e "SELECT 1"; do sleep 1; done; docker compose exec -T db mariadb --protocol=tcp -h 127.0.0.1 -uroot -pfixture-db demo -e "create table sentinel as select 42 as v"'; python3 tests/ci/redis-case.py seed "$ROOT" "$BIN";;
mongo) sourcecmd "until docker compose exec -T db mongosh --quiet --eval 'db.adminCommand({ping:1}).ok';do sleep 1;done; docker compose exec -T db mongosh --quiet --eval 'db.sentinel.insertOne({value:42})'";;
esac
if test "$express" = 1;then source tests/ci/express-case.sh;exit;elif test "$express" = 2;then source tests/ci/express-retention.sh;exit
elif test "$web_fixture" = 1;then source tests/ci/express-web.sh;exit;fi
if test "$suite" = recovery;then source tests/ci/recovery.sh;exit;fi
export XDG_CONFIG_HOME="$ROOT/config"
"$BIN" profiles add fixture-source --host source --label "Source fixture" --root /srv
"$BIN" profiles add fixture-target --host target --label "Target fixture" --root /srv
"$BIN" profiles list | jq -e '."fixture-source".host=="source" and ."fixture-target".root=="/srv"'
test "$(stat -c %a "$XDG_CONFIG_HOME/dockshift/profiles.json")" = 600
if "$BIN" profiles add fixture-target --host source;then exit 1;fi
"$BIN" profiles add fixture-temporary --host source
"$BIN" profiles add fixture-temporary --host target --root /srv --replace
"$BIN" profiles list | jq -e '."fixture-temporary".host=="target"'
"$BIN" profiles remove fixture-temporary
"$BIN" profiles list | jq -e 'has("fixture-temporary")|not'
"$BIN" hosts | grep -Fx source
"$BIN" inspect --host profile:fixture-source > "$ROOT/inspect.json"
"$BIN" migrate --from profile:fixture-source --to profile:fixture-target --project demo --dry-run > "$ROOT/default-plan.json"
jq -e '.destination=="/srv/demo"' "$ROOT/default-plan.json"
ssh target 'test ! -e /srv/demo'
base=(migrate --from profile:fixture-source --to profile:fixture-target --project demo --destination /srv/moved --bandwidth-mib 20)
if test "$suite" = postgres-redis;then base+=(--proxy);fi
if test "$suite" = hot-direct-rollback;then base+=(--mode hot --transfer direct);fi
"$BIN" "${base[@]}" > "$ROOT/plan.json"
jq -e '.options.bandwidth_mib==20 and .estimate.project_files_kib>0 and .estimate.source_free_kib>0 and .estimate.target_free_kib>0' "$ROOT/plan.json"
if test "$suite" = postgres-redis;then jq -e '.proxies|length==2 and (map(.domains[])|sort)==["caddy.example.test","example.test"]' "$ROOT/plan.json";fi
if test "$suite" = hot-direct-rollback;then jq -e '.options.transfer=="Direct"' "$ROOT/plan.json";fi
if grep -q fixture-redaction-marker "$ROOT/plan.json" "$ROOT/inspect.json";then echo "redaction failed";exit 1;fi
ssh target 'test ! -e /srv/moved'
if test "$suite" = hot-direct-rollback; then
  # A conflicting existing volume is never deleted, even with --yes.
  ssh target 'docker volume create demo_assets >/dev/null'
  if "$BIN" "${base[@]}" --yes; then exit 1; fi
  ssh target 'docker volume inspect demo_assets >/dev/null && docker volume rm demo_assets >/dev/null'
  # Target-only health failure after source stop produces verifiable rollback.
  # Target-only healthcheck failure exercises the real rollback.
  sourcecmd "sed -i '/    command:/a\\    healthcheck: {test: [\"CMD\", \"test\", \"-f\", \"/etc/source-only\"], interval: 1s, retries: 1}' compose.yaml"
  sourcecmd 'docker compose up -d; docker compose exec -T app touch /etc/source-only; until test "$(docker inspect -f "{{.State.Health.Status}}" "$(docker compose ps -q app)")" = healthy;do sleep 1;done'
  if "$BIN" "${base[@]}" --yes > "$ROOT/failed.json" 2> "$ROOT/failed.log";then echo expected rollback;exit 1;fi
  grep 'rollback completed' "$ROOT/failed.log"
  sourcecmd 'docker compose exec -T app test -f /assets/probe'
  ssh target 'set -e; test ! -e /srv/moved; test -z "$(docker ps -aq --filter label=com.docker.compose.project=demo)";test -z "$(docker volume ls -q --filter label=com.docker.compose.project=demo)"'
  sourcecmd 'sed -i "/    healthcheck:/d" compose.yaml; docker compose up -d'
fi
if test "$suite" = guided-post-start-retention;then
  # Only on disposable engines: force target health failure after startup.
  sourcecmd "sed -i '/    command:/a\\    healthcheck: {test: [\"CMD\", \"test\", \"-f\", \"/etc/source-only\"], interval: 1s, retries: 1}' compose.yaml"
  sourcecmd 'docker compose up -d; docker compose exec -T app touch /etc/source-only; until test "$(docker inspect -f "{{.State.Health.Status}}" "$(docker compose ps -q app)")" = healthy;do sleep 1;done'
  "$BIN" wizard prepare --from source --to target --project demo --destination /srv/moved --no-web > "$ROOT/wizard.txt"
  op=$("$BIN" wizard list | jq -r '.[0].id')
  for step in backup dependencies fence;do "$BIN" wizard confirm "$op" "$step" --yes >/dev/null;done
  if "$BIN" wizard apply "$op" --yes > "$ROOT/failed.json" 2> "$ROOT/failed.log";then echo expected guided failure;exit 1;fi
  grep 'target startup may have accepted writes' "$ROOT/failed.log"
  if "$BIN" recover "$op" --rollback --yes;then echo destructive rollback allowed;exit 1;fi
  "$BIN" wizard status "$op" | grep 'TARGET STARTUP MAY HAVE ACCEPTED WRITES'
  sourcecmd 'test -z "$(docker compose ps -q)"'
  ssh target 'test -d /srv/moved; test -n "$(docker ps -aq --filter label=com.docker.compose.project=demo)"'
  echo 'PASS guided post-start failure: source stopped; target retained; destructive rollback refused'
  exit
fi
if test "$suite" = mariadb;then
  DOCKSHIFT_CI_SCREENSHOTS="$(pwd)/.tui-captures" python3 tests/ci/tui-smoke.py "$BIN"
elif test "$suite" = postgres-redis;then
  python3 tests/ci/compose-probe-case.py "$ROOT" "$BIN"
  python3 tests/ci/redis-case.py gates "$ROOT" "$BIN"
  python3 tests/ci/redis-case.py rollback "$ROOT" "$BIN"
  "$BIN" wizard prepare --from profile:fixture-source --to profile:fixture-target --project demo --destination /srv/moved --review-proxy --site example.test,127.0.0.1,18089 --site caddy.example.test,127.0.0.1,18089 > "$ROOT/wizard.txt"
  op=$("$BIN" wizard list | jq -r '.[0].id')
  test -n "$op"
  grep 'NEXT: backup' "$ROOT/wizard.txt"
  if "$BIN" wizard apply "$op" --yes;then echo premature apply;exit 1;fi
  if "$BIN" wizard confirm "$op" dns --yes;then echo premature DNS;exit 1;fi
  if "$BIN" wizard confirm "$op" backup;then echo missing attestation accepted;exit 1;fi
  sourcecmd 'test -n "$(docker compose ps -q)"'
  ssh target 'test ! -e /srv/moved'
  for step in backup dependencies fence;do "$BIN" wizard confirm "$op" "$step" --yes >/dev/null;done
  "$BIN" wizard status "$op" | grep 'READY: M'
  "$BIN" wizard apply "$op" --yes > "$ROOT/result.txt"
  grep 'NEXT: application' "$ROOT/result.txt"
  test "$(targetcmd 'docker compose exec -T db psql -U postgres -Atc "select v from sentinel"')" = 42
  targetcmd 'test ! -e .dockshift-proxy-review'
  "$BIN" report "$op" --format json | jq -e '(.transferred|all(.artifact|startswith("proxy-")|not)) and .summary.ports==[18089]'
  "$BIN" wizard confirm "$op" application --yes >/dev/null
  "$BIN" wizard confirm "$op" proxy --yes >/dev/null
  # Real local TLS using throwaway CA and two SANs; DNS remains untouched.
  python3 tests/ci/tls-receipts.py "$ROOT/receipts"
  mapfile -t proof < "$ROOT/receipts";test "${#proof[@]}" -eq 2
  if "$BIN" wizard confirm "$op" dns --yes;then echo DNS gate bypassed;exit 1;fi
  if "$BIN" wizard confirm "$op" origin-tls --yes --receipt "example.test 192.0.2.1 0 200" --receipt "${proof[1]}";then echo wrong target accepted;exit 1;fi
  if "$BIN" wizard confirm "$op" origin-tls --yes --receipt "example.test 127.0.0.1 60 200" --receipt "${proof[1]}";then echo untrusted cert accepted;exit 1;fi
  if "$BIN" wizard confirm "$op" origin-tls --yes --receipt "${proof[0]}" --receipt "${proof[0]}";then echo duplicate receipt accepted;exit 1;fi
  "$BIN" wizard confirm "$op" origin-tls --yes --receipt "${proof[0]}" --receipt "${proof[1]}" >/dev/null
  # These confirmations simulate completed operator DNS checks in the isolated fixture.
  "$BIN" wizard confirm "$op" dns --yes >/dev/null
  "$BIN" wizard confirm "$op" public-tls --yes --receipt "${proof[0]}" --receipt "${proof[1]}" >/dev/null
  "$BIN" wizard confirm "$op" final --yes | grep 'CUTOVER CHECKLIST COMPLETE'
  "$BIN" wizard export "$op" --format json --output "$ROOT/cutover.json"
  jq -e '.journal.guide.confirmations|length==9 and .[5].evidence[0]=="example.test 127.0.0.1 0 200"' "$ROOT/cutover.json"
  test "$(stat -c %a "$ROOT/cutover.json")" = 600
  if "$BIN" wizard export "$op" --output "$ROOT/cutover.json";then echo overwrite allowed;exit 1;fi
  if "$BIN" recover "$op" --rollback --yes;then echo destructive rollback allowed;exit 1;fi
  echo 'PASS WEB guided cutover: proxy metadata only, ordered manual gates, trusted TLS fixtures, resume/export'
else
  "$BIN" "${base[@]}" --yes > "$ROOT/result.json"
  jq -e '.target=="target" and (.artifacts|length)>0' "$ROOT/result.json"
  if test "$suite" = postgres-redis;then jq -e '.ports==[18089]' "$ROOT/result.json";fi
fi
targetcmd 'test "$(cat code/note)" = hello-fixture; test "$(sqlite3 code/ledger.sqlite "select v from t")" = 42; docker compose exec -T app grep -Fx assetdata /assets/probe'
op=$("$BIN" jobs | jq -r '.[]|select(.phase=="committed")|.id')
test -n "$op"
"$BIN" report "$op" --format json --output "$ROOT/report.json"
"$BIN" report "$op" --format markdown --output "$ROOT/report.md"
test "$(stat -c %a "$ROOT/report.json")" = 600
jq -e '.phase=="committed" and (.transferred|length>0)' "$ROOT/report.json"
grep -F 'Verified transferred snapshots' "$ROOT/report.md"
if "$BIN" report "$op" --output "$ROOT/report.md";then echo report overwrite permitted;exit 1;fi
if grep -R fixture-redaction-marker "$ROOT"/report.*;then echo secret leakage in report;exit 1;fi
sourcecmd 'test -z "$(docker compose ps -q)"; test ! -e /tmp/dockshift-lock-demo'
targetcmd 'test ! -e /tmp/dockshift-lock-demo; test "$(stat -c %a .)" = 700' 
case "$suite" in
postgres-redis) targetcmd 'test ! -e .dockshift-proxy-review'; test "$(targetcmd 'docker compose exec -T db psql -U postgres -Atc "select v from sentinel"')" = 42; python3 tests/ci/redis-case.py verify "$ROOT" "$BIN";;
mysql-valkey) targetcmd 'docker compose exec -T db mysql --protocol=tcp -h 127.0.0.1 -uroot -pfixture-db -Ns demo -e "SELECT v FROM sentinel"'|grep -Fx 42; test "$(targetcmd 'docker compose exec -T cache valkey-cli get sentinel')" = forty-two;;
mariadb) targetcmd 'docker compose exec -T db mariadb --protocol=tcp -h 127.0.0.1 -uroot -pfixture-db -Ns demo -e "SELECT v FROM sentinel"'|grep -Fx 42; python3 tests/ci/redis-case.py verify "$ROOT" "$BIN";;
mongo) targetcmd "docker compose exec -T db mongosh --quiet --eval 'db.sentinel.findOne({value:42}).value'"|grep -Fx 42;;
esac
if grep -Rq fixture-redaction-marker "$HOME/.local/share/dockshift/logs";then echo "log redaction failed";exit 1;fi
echo "PASS $suite: dry-run, scoped transfer, source state, target data, redaction"
