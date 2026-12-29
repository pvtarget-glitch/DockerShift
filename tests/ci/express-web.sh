# Included ONLY by two-hosts.sh with disposable nested Docker engines.
# CA, private keys, certs and account fixtures stay outside the Git checkout.
export XDG_CONFIG_HOME="$ROOT/config" DOCKSHIFT_CI_WEB=1 DOCKSHIFT_CI_SCREENSHOTS="$ROOT/web-captures"
umask 077
D="$ROOT/tls-fixture"; mkdir "$D"
openssl req -x509 -newkey rsa:2048 -nodes -days 40 -subj '/CN=disposable DockShift test CA' -keyout "$D/ca.key" -out "$D/ca.pem" >/dev/null 2>&1
for domain in site.fixture.test unrelated.fixture.test;do
 openssl req -newkey rsa:2048 -nodes -subj "/CN=$domain" -keyout "$D/$domain.key" -out "$D/$domain.csr" >/dev/null 2>&1
 printf 'subjectAltName=DNS:%s\n' "$domain" > "$D/ext"
 openssl x509 -req -in "$D/$domain.csr" -CA "$D/ca.pem" -CAkey "$D/ca.key" -CAcreateserial -days 30 -extfile "$D/ext" -out "$D/$domain.leaf" >/dev/null 2>&1
 cat "$D/$domain.leaf" "$D/ca.pem" > "$D/$domain.fullchain"
done
for host in source target;do
 ssh "$host" 'set -eu; mkdir -p /etc/nginx/conf.d /etc/letsencrypt/live /etc/letsencrypt/archive /usr/local/share/ca-certificates; chmod 755 /etc/nginx/conf.d /etc/letsencrypt/live /etc/letsencrypt/archive'
 ssh "$host" 'cat >/usr/local/share/ca-certificates/dockshift-fixture.crt; update-ca-certificates >/dev/null 2>&1' < "$D/ca.pem"
 ssh "$host" 'cat >/etc/nginx/nginx.conf' <<'NGINX'
worker_processes 1;
pid /run/nginx.pid;
events { worker_connections 128; }
http {
 include /etc/nginx/mime.types;
 include /etc/nginx/conf.d/*.conf;
}
NGINX
done
lineage(){
 host=$1;domain=$2
 ssh "$host" "set -eu; mkdir -m700 /etc/letsencrypt/archive/$domain /etc/letsencrypt/live/$domain"
 ssh "$host" "umask 077;cat >/etc/letsencrypt/archive/$domain/fullchain1.pem" < "$D/$domain.fullchain"
 ssh "$host" "umask 077;cat >/etc/letsencrypt/archive/$domain/privkey1.pem" < "$D/$domain.key"
 ssh "$host" "ln -s ../../archive/$domain/fullchain1.pem /etc/letsencrypt/live/$domain/fullchain.pem; ln -s ../../archive/$domain/privkey1.pem /etc/letsencrypt/live/$domain/privkey.pem"
}
lineage source site.fixture.test
lineage target unrelated.fixture.test
ssh source 'cat >/etc/nginx/conf.d/site.conf' <<'NGINX'
server {
 listen 443 ssl;
 server_name site.fixture.test;
 ssl_certificate /etc/letsencrypt/live/site.fixture.test/fullchain.pem;
 ssl_certificate_key /etc/letsencrypt/live/site.fixture.test/privkey.pem;
 location / {
   proxy_pass http://127.0.0.1:18089;
   proxy_http_version 1.1;
   proxy_set_header Host $host;
   proxy_set_header X-Forwarded-Proto $scheme;
 }
}
server { listen 80; server_name site.fixture.test; return 301 https://$host$request_uri; }
NGINX
ssh target 'cat >/etc/nginx/conf.d/unrelated.conf' <<'NGINX'
server { listen 80; server_name unrelated.fixture.test; return 200 "unrelated-fixture"; }
server {
 listen 443 ssl;
 server_name unrelated.fixture.test;
 ssl_certificate /etc/letsencrypt/live/unrelated.fixture.test/fullchain.pem;
 ssl_certificate_key /etc/letsencrypt/live/unrelated.fixture.test/privkey.pem;
 return 200 "unrelated-fixture";
}
NGINX
# A different, working target workload genuinely owns the original HTTP port.
ssh target 'docker run --name unrelated-app -d -p 127.0.0.1:18089:80 nginx:alpine >/dev/null;docker exec unrelated-app sh -ec "echo unrelated-app > /usr/share/nginx/html/index.html"'
ssh target 'n=0;until test "$(curl --noproxy "*" -fsS http://127.0.0.1:18089/ 2>/dev/null)" = unrelated-app;do n=$((n+1));test "$n" -le 30;sleep 1;done'
for host in source target;do ssh "$host" 'nginx -t; nginx';done
src_state(){ sourcecmd 'docker inspect -f "{{.Id}} {{.State.Running}} {{.State.StartedAt}}" "$(docker compose ps -q app)"'; }
unrelated_state(){ ssh target 'sha256sum /etc/nginx/conf.d/unrelated.conf; docker inspect -f "{{.Id}} {{.State.Running}} {{.State.StartedAt}}" unrelated-app'; }
site_status(){ ssh "$1" 'ip=$(echo "$SSH_CONNECTION"|cut -d" " -f3); curl --noproxy "*" --resolve "'"$2"':443:$ip" -fsS "https://'"$2"'/"'; }
test "$(site_status source site.fixture.test)" = migrated-fixture
test "$(site_status target unrelated.fixture.test)" = unrelated-fixture
before=$(src_state); unrelated=$(unrelated_state)
dry(){ "$BIN" migrate --from source --to target --project demo --destination /srv/demo --express --dry-run; }
ui(){ python3 tests/ci/tui-smoke.py "$BIN" "$@"; }

if test "$express" = 3;then
  # Pre-existing exact target hostname is a blocker before downtime.
  ssh target 'printf "%s\n" "server { listen 80; server_name site.fixture.test; return 200; }" >/etc/nginx/conf.d/conflict.conf; nginx -t >/dev/null 2>&1;nginx -s reload >/dev/null 2>&1'
  if dry >"$ROOT/conflict.log" 2>&1;then exit 1;fi
  ui --express-block
  test "$before" = "$(src_state)"; test "$unrelated" = "$(unrelated_state)"
  ssh target 'rm /etc/nginx/conf.d/conflict.conf;nginx -t >/dev/null 2>&1;nginx -s reload >/dev/null 2>&1'
  # Unsafe shared PROXY-protocol listeners must not be automatically touched.
  ssh target 'cp /etc/nginx/conf.d/unrelated.conf /tmp/original;sed -i "s/listen 443 ssl;/listen 443 ssl proxy_protocol;/" /etc/nginx/conf.d/unrelated.conf'
  if dry >"$ROOT/stream.log" 2>&1;then exit 1;fi
  test "$before" = "$(src_state)"
  ssh target 'mv /tmp/original /etc/nginx/conf.d/unrelated.conf'
  test "$unrelated" = "$(unrelated_state)"
fi
# Both CLI dry-run and real TUI must display exactly the proposed remap and site.
if ! dry > "$ROOT/web-plan.json";then
  jq -r '.blockers[]?' "$ROOT/web-plan.json" 2>/dev/null || :
  exit 1
fi
jq -e '.remaps|length==1 and .[0].binding.published==18089 and .[0].binding.target==80 and .[0].binding.host_ip=="127.0.0.1" and .[0].binding.protocol=="tcp" and .[0].new_port==20000' "$ROOT/web-plan.json" >/dev/null
jq -e '.web.domain=="site.fixture.test" and .web.target_port==20000 and .web.status==200' "$ROOT/web-plan.json" >/dev/null
! grep -Eq 'BEGIN .*PRIVATE KEY|fixture-redaction-marker|PRIVATE_FILE_SETTING|--requirepass|unrelated\.fixture\.test' "$ROOT/web-plan.json"
test "$before" = "$(src_state)"
ssh target 'test ! -e /srv/demo; test -z "$(find /etc/nginx/conf.d -name "dockshift-*.conf")"'

if test "$express" = 4;then
  # Only the first new-site reload fails. The actual nginx binary and running
  # master remain unchanged and rollback's second reload is real.
  ssh target 'cat >/usr/local/sbin/nginx; chmod 700 /usr/local/sbin/nginx; touch /tmp/fail-new-reload' <<'WRAP'
#!/bin/sh
if test "$*" = "-s reload" && test -f /tmp/fail-new-reload;then
 rm /tmp/fail-new-reload; exit 1
fi
exec /usr/sbin/nginx "$@"
WRAP
  ssh target 'test "$(command -v nginx)" = /usr/local/sbin/nginx'
  if "$BIN" migrate --from source --to target --project demo --destination /srv/demo --express --yes >"$ROOT/web-fail.log" 2>&1;then exit 1;fi
  grep -q 'source remains stopped and target retained' "$ROOT/web-fail.log"
  grep -q 'scoped rollback' "$ROOT/web-fail.log"
  ! grep -Eq 'BEGIN .*PRIVATE KEY|fixture-redaction-marker|PRIVATE_FILE_SETTING' "$ROOT/web-fail.log"
  ssh target 'test ! -e /tmp/fail-new-reload;test -z "$(find /etc/nginx/conf.d -name "dockshift-*.conf")";test -z "$(find /etc/nginx -maxdepth 1 -type d -name "dockshift-*")";test -z "$(find /var/lib -maxdepth 1 -type d -name "dockshift-web-*")";test -d /srv/demo;test -n "$(docker ps -q --filter label=com.docker.compose.project=demo)"'
  sourcecmd 'test -z "$(docker compose ps -q)"'
  test "$unrelated" = "$(unrelated_state)";test "$(site_status target unrelated.fixture.test)" = unrelated-fixture
  op=$("$BIN" jobs|jq -r '.[]|select(.phase=="applying")|.id')
  test -n "$op"
  if "$BIN" recover "$op" --rollback --yes;then exit 1;fi
  echo 'PASS actual failed Nginx reload: only operation-owned site/key/webroot rolled back, target application+backup retained, source stopped, unrelated site/container unchanged'
  return
fi
ui --express
op=$("$BIN" jobs|jq -r '.[]|select(.phase=="committed" and .express)|.id');test -n "$op"
j="$XDG_STATE_HOME/dockshift/jobs/$op.json"
jq -e '.summary.origin.status==200 and .summary.port_override!=null and .summary.remaps[0].new_port==20000' "$j" >/dev/null
! grep -Eq 'BEGIN .*PRIVATE KEY|fixture-redaction-marker|PRIVATE_FILE_SETTING' "$j"
backup=$(jq -r .express_backup "$j")
test -s "$backup/RESTORE-CHECK.txt"
test -z "$(find "$backup" -iname "*certificate*" -o -iname "*.pem")"
(cd "$backup";sha256sum -c SHA256SUMS)
sourcecmd 'test -z "$(docker compose ps -q)"'
ssh target 'test "$(stat -c %a /etc/nginx/dockshift-'"$op"'/privkey.pem)" = 600;test "$(stat -c %a /etc/nginx/dockshift-'"$op"')" = 700;test -f /srv/demo/.dockshift-ports-'"$op"'.yaml;test "$(stat -c %a /srv/demo/.dockshift-ports-'"$op"'.yaml)" = 600'
ssh target 'docker inspect -f "{{json .NetworkSettings.Ports}}" "$(docker ps -q --filter label=com.docker.compose.project=demo --filter label=com.docker.compose.service=app)"' | jq -e '."80/tcp"==[{"HostIp":"127.0.0.1","HostPort":"20000"}]' >/dev/null
test "$(site_status target site.fixture.test)" = migrated-fixture
test "$(site_status target unrelated.fixture.test)" = unrelated-fixture
test "$unrelated" = "$(unrelated_state)"
test "$(ssh target 'curl --noproxy "*" -fsS http://127.0.0.1:18089/')" = unrelated-app
# Verify ACME exception is accessible, but temporary key/etc are not served.
ssh target 'echo fixture-challenge > /var/lib/dockshift-web-'"$op"'/.well-known/acme-challenge/probe;chmod 644 /var/lib/dockshift-web-'"$op"'/.well-known/acme-challenge/probe'
test "$(ssh target 'ip=$(echo "$SSH_CONNECTION"|cut -d" " -f3); curl -fsS --noproxy "*" --resolve "site.fixture.test:80:$ip" http://site.fixture.test/.well-known/acme-challenge/probe')" = fixture-challenge
ssh target 'rm /var/lib/dockshift-web-'"$op"'/.well-known/acme-challenge/probe'
# Fixture uses private Docker IP and a local CA; public DNS/ACME must not be
# attempted by web-finish without a genuine matching public endpoint.
if "$BIN" web-finish "$op" --yes >"$ROOT/dns-fail.log" 2>&1;then exit 1;fi
grep -q 'direct public IPv4 target' "$ROOT/dns-fail.log"
ssh target 'test ! -e /etc/nginx/dockshift-'"$op"'/renew-nginx'
echo 'PASS actual Express mixed Compose remap, bound endpoint verified, dedicated trusted TLS, HTTP-01 path prepared, unrelated web+container preserved; public DNS/ACME not attempted'
