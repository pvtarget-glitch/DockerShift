"""Only invoked inside two-hosts.sh's isolated Docker-in-Docker lab (no live hosts)."""
import json
import os
import pathlib
import secrets
import shlex
import subprocess as sp
import sys

step, root, exe = sys.argv[1:]
base = pathlib.Path(root)
assert base.is_dir() and os.environ["HOME"] == str(base / "home")
path = base / "redis.secret"
if step == "init":
    # Random per-run canary plus characters that cannot survive shell interpolation.
    pw = "RC4-" + secrets.token_hex(14) + " .;$()!\"#"
    path.touch(mode=0o600)
    path.write_text(pw)
    sp.run(["ssh","source","umask 077; cat >> /srv/demo/.env"],input=("DS_CACHE_PASS='"+pw+"'\n").encode(),check=True)
    sys.exit(0)
pw = path.read_bytes()
payload = b"\x00\xff dockshift\r\n" + bytes(range(256))
def command(host, body):
    return sp.check_output(["ssh",host,body],stderr=sp.DEVNULL)
def redis(host, args, extra=b"", password=pw):
    work = "/srv/demo" if host=="source" else os.environ.get("EXPRESS_TARGET_DIR","/srv/moved")
    # Test client uses independently supplied fixture credentials, never introspection.
    body = 'IFS= read -r REDISCLI_AUTH; export REDISCLI_AUTH; exec redis-cli --raw "$@"'
    cmd = ["docker","compose","-p","demo","exec","-T","cache","sh","-ec",body,"fixture",*args]
    p = sp.run(["ssh",host,"cd "+work+" && "+shlex.join(cmd)],input=password+b"\n"+extra,capture_output=True,check=True)
    assert not p.stderr, "unexpected Redis stderr"
    return p.stdout
def app_state():
    return command("source", """cd /srv/demo && docker inspect -f '{{.Id}} {{.State.Running}} {{.State.StartedAt}}' "$(docker compose ps -q app)" """)
def run_cli(tail, name):
    args = [exe, "migrate", "--from","source","--to","target","--project","demo","--destination","/srv/moved",*tail]
    p = sp.run(args,capture_output=True,timeout=420)
    (base / (name+".out")).write_bytes(p.stdout)
    (base / (name+".err")).write_bytes(p.stderr)
    assert pw not in p.stdout+p.stderr
    return p
def blocked(needle):
    before = app_state()
    assert b" true " in before
    p = run_cli(["--dry-run"], "reject-"+needle)
    # The CLI can exit nonzero for blockers; its sanitized JSON plan is evidence.
    assert any(needle in s.lower() for s in json.loads(p.stdout)["blockers"])
    assert run_cli(["--yes"], "apply-reject-"+needle).returncode
    assert before == app_state()
    command("target","test ! -e /srv/moved")
def marker(host):
    return command(host, "docker inspect -f '{{.Id}} {{.State.StartedAt}} {{.State.Running}}' rc4-unrelated")

if step == "seed":
    assert redis("source",["-x","SET","sentinel"],payload) == b"OK\n"
    # Exercise the existing in-container *_FILE and environment sources against
    # the same live authenticated server, without putting the fixture secret in argv.
    probe = pathlib.Path("src/discovery/redis_container.sh").read_text()
    for setting in ("REDIS_PASSWORD","VALKEY_PASSWORD_FILE"):
        setup = 'IFS= read -r pw; '
        if setting=="REDIS_PASSWORD":
            setup += 'REDIS_PASSWORD="$pw"; export REDIS_PASSWORD; '
        else:
            setup += 'umask 077; f=$(mktemp); trap \'rm -f -- "$f"\' EXIT; printf "%s" "$pw" > "$f"; VALKEY_PASSWORD_FILE="$f"; export VALKEY_PASSWORD_FILE; '
        setup += 'sh -eu -c "$1" dockshift check'
        args = ["docker","compose","exec","-T","cache","sh","-eu","-c",setup,"fixture",probe]
        r=sp.run(["ssh","source","cd /srv/demo && "+shlex.join(args)],input=pw+b"\n\n",capture_output=True)
        assert not r.returncode and not r.stdout and not r.stderr, "env or password-file compatibility"
    command("target","docker run -d --network none --name rc4-unrelated alpine:3.21 sleep infinity >/dev/null")
    (base / "unrelated.state").write_bytes(marker("target"))
elif step == "gates":
    # Real Redis temporarily rejects the declared credential. No container recreation.
    wrong = pw+b"-other"
    assert redis("source",["-x","CONFIG","SET","requirepass"],wrong)==b"OK\n"
    blocked("authentication")
    assert redis("source",["-x","CONFIG","SET","requirepass"],pw,password=wrong)==b"OK\n"
    for key, bad, good in (("dir","/tmp","/data"),("appendonly","yes","no")):
        assert redis("source",["CONFIG","SET",key,bad])==b"OK\n"
        blocked("unsupported redis")
        assert redis("source",["CONFIG","SET",key,good])==b"OK\n"
    assert redis("source",["ACL","SETUSER","fixture","off"])==b"OK\n"
    blocked("unsupported redis")
    assert redis("source",["ACL","DELUSER","fixture"])==b"1\n"
    good = run_cli(["--dry-run"], "working-plan")
    assert good.returncode==0 and not json.loads(good.stdout)["blockers"]
elif step == "rollback":
    # Fail the target-only build (before target startup), after all RDB snapshots.
    command("source", "printf 'FROM alpine:3.21\nCOPY missing-build-fixture /never\n' > /srv/demo/app-build/Dockerfile")
    failed = run_cli(["--yes"], "protected-rollback")
    assert failed.returncode and b"rollback completed" in failed.stderr.lower()
    assert b" true " in app_state() and redis("source",["GET","sentinel"])==payload+b"\n"
    assert marker("target") == (base/"unrelated.state").read_bytes()
    command("target", "test ! -e /srv/moved && test -z \"$(docker ps -aq --filter label=com.docker.compose.project=demo)\"")
    command("source", "printf 'FROM alpine:3.21\n' > /srv/demo/app-build/Dockerfile")
elif step == "verify":
    assert redis("target",["GET","sentinel"])==payload+b"\n", "binary Redis bytes differ after migration"
    assert marker("target") == (base/"unrelated.state").read_bytes()
    # Scan controller artifacts (including traces and journals), never print a match.
    for p in base.rglob("*"):
        if p.is_file() and not p.is_symlink() and p!=path and p.stat().st_size < 12*1024*1024:
            assert pw.split(b" ")[0] not in p.read_bytes(), "credential leaked into operator output"
    print("PASS command-only requirepass; binary RDB; safe auth/AOF/dir/ACL blockers; source rollback; unrelated target preserved; redaction")
else:
    raise ValueError("unexpected fixture step")
