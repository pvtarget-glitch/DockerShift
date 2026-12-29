# Invoked via sh -eu with quoted positional args. Never run the application,
# expose ports, use source credentials, or mount a project/daemon socket.
run=$1; image=$2; db=$3; archive=$4
if test "$db" = redis; then
  cid=$(docker create --network none --label "io.dockshift.rehearsal=$run" "$image" redis-server --appendonly no --save "")
else
  cid=$(docker create --network none --label "io.dockshift.rehearsal=$run" -e POSTGRES_HOST_AUTH_METHOD=trust "$image")
fi
cleanup(){ test "$(docker inspect -f '{{index .Config.Labels "io.dockshift.rehearsal"}}' "$cid")" = "$run" && docker rm -fv "$cid" >/dev/null; }
trap cleanup EXIT
if test "$db" = redis; then
  docker cp "$archive" "$cid:/data/dump.rdb"
  docker start "$cid" >/dev/null
  i=0; until test "$(docker exec "$cid" redis-cli --raw PING 2>/dev/null)" = PONG; do i=$((i+1));test "$i" -lt 60;sleep 1;done
  docker exec "$cid" redis-check-rdb /data/dump.rdb >/dev/null
  docker exec "$cid" redis-cli INFO persistence | tr -d '\r' | grep -qx 'loading:0'
  a=$(sha256sum -- "$archive"); b=$(docker exec "$cid" sha256sum /data/dump.rdb); test "${a%% *}" = "${b%% *}"
else
  docker start "$cid" >/dev/null
  i=0; until docker exec "$cid" pg_isready -q -h 127.0.0.1; do i=$((i+1));test "$i" -lt 60;sleep 1;done
  docker exec "$cid" createdb -U postgres dockshift_test
  docker exec -i "$cid" pg_restore --exit-on-error --single-transaction --no-owner -U postgres -d dockshift_test < "$archive"
  docker exec "$cid" psql -X -v ON_ERROR_STOP=1 -At -U postgres -d dockshift_test -c 'SELECT 1' | grep -qx 1
fi
