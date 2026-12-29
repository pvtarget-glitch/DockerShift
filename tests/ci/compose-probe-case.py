"""Test early and final model checks with real distinct Compose versions."""
import json
import pathlib
import shlex
import subprocess as sp
import sys
import os
root, exe = pathlib.Path(sys.argv[1]), sys.argv[2]
assert os.environ["HOME"] == str(root/"home")
def ssh(host, script, data=None):
    return sp.run(["ssh",host,script],input=data,capture_output=True,check=True).stdout
def state():
    return ssh("source", """cd /srv/demo && docker inspect -f '{{.Id}} {{.State.Running}} {{.State.StartedAt}}' "$(docker compose ps -q app)" """)
before=state()
assert b" true " in before
base=[exe,"migrate","--from","source","--to","target","--project","demo","--destination","/srv/moved"]
plan=sp.run(base+["--dry-run"],capture_output=True,check=True)
notes=json.loads(plan.stdout)["notes"]
assert any("2.32.1" in n and "5.8.1" in n for n in notes)
ssh("target","test ! -e /srv/moved; test -z \"$(find /srv -maxdepth 1 -name '.dockshift-job-*')\"")
plugin="/root/.docker/cli-plugins/docker-compose"
real="/root/.docker/compose-ci-real"
ssh("target","mv -- "+plugin+" "+real)
try:
    for mode in ("early","final"):
        # Actual Compose sees a different effective environment; wrapper is
        # only a fixture. The second variant injects drift at final destination.
        condition="true" if mode=="early" else '[ "$PWD" = /srv/moved ]'
        wrapper=f"""#!/bin/sh
if {condition}; then export APP_TOKEN=fixture-target-override; fi
exec {real} "$@"
"""
        ssh("target", "umask 077; cat > "+plugin+"; chmod 700 "+plugin, wrapper.encode())
        result=sp.run(base+["--yes"],capture_output=True,timeout=420)
        output=result.stdout+result.stderr
        assert result.returncode and b"service app: environment" in output and b"rollback completed" in output
        assert b"fixture-redaction-marker" not in output and b"fixture-target-override" not in output
        if mode=="early":
            assert state()==before, "source restarted during early preflight"
            assert b"Quiesce application writers" not in output
        else:
            assert b"Quiesce application writers" in output and b" true " in state()
        ssh("target","test ! -e /srv/moved; test -z \"$(find /srv -maxdepth 1 -name '.dockshift-job-*')\"; test -z \"$(docker ps -aq --filter label=com.docker.compose.project=demo)\"")
        ssh("source","test -z \"$(find /srv -maxdepth 1 -name '.dockshift-job-*')\"")
finally:
    ssh("target","mv -f -- "+real+" "+plugin)
print("PASS early Compose mismatch before source stop; final revalidation catches target-only drift; cleanup and redacted diagnostics")
