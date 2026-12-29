"""Run the real CLI against synthetic discovery records, never a real SSH server."""
import json
import os
import pathlib
import subprocess
import sys
import tempfile

exe = pathlib.Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory() as d:
    h = pathlib.Path(d)
    records = [
        {"Name": name, "ConfigFiles": file, "Status": "running(1)"}
        for name, file in [
            ("root", "/root/docker-compose.yml"), ("fsroot", "/compose.yaml"),
            ("home", "/home/lab/compose.yml"), ("etc", "/etc/lab/compose.yml"),
            ("shared", "/srv/compose.yml"), ("daemon", "/var/lib/docker/compose.yml"),
        ]
    ]
    (h / "inventory.json").write_text(json.dumps(records))
    (h / ".ssh").mkdir()
    (h / ".ssh/dummy").write_text("SYNTHETIC-NOT-A-KEY")
    # Raw inventory is the only allowed remote read. Anything else, including
    # size estimation, compose config, creating a tar, or writing to the target, fails.
    ssh = h / "ssh"
    ssh.write_text("""#!/bin/sh
for last do :; done
case " $* " in *" -O exit "*) exit 0;; esac
case "$last" in
  *"docker compose ls -a --format json"*) cat "$HOME/inventory.json";;
  *) touch "$HOME/unexpected-action"; exit 91;;
esac
""")
    ssh.chmod(0o700)
    env = dict(os.environ, HOME=d, XDG_STATE_HOME=d+"/state", XDG_DATA_HOME=d+"/data",
               XDG_CONFIG_HOME=d+"/config", PATH=d+os.pathsep+os.environ["PATH"])
    def run(*args):
        return subprocess.run([exe, *args], env=env, capture_output=True, timeout=10)
    inventory = run("inspect", "--host", "lab-old")
    assert inventory.returncode == 0, inventory.stderr
    rows = json.loads(inventory.stdout)
    assert len(rows) == len(records) and all("blocker" in r and "topology" not in r for r in rows)
    for project in ("root", "fsroot", "home", "etc", "shared", "daemon"):
        for mode in ("--dry-run", "--yes"):
            r = run("migrate", "--from", "lab-old", "--to", "lab-new",
                    "--project", project, "--destination", "/srv/new-lab", mode)
            assert r.returncode and b"dedicated directory" in r.stderr, (project, mode, r.stderr)
            assert b"SYNTHETIC-NOT-A-KEY" not in r.stderr + r.stdout
    assert not (h / "unexpected-action").exists(), "unexpected remote command"
    assert not list((h / "state").rglob("*.json")), "operation journal must not be allocated"
    print("PASS 6 protected project roots: inventory visible, dry-run/apply blocked before model, walk, archive or mutation")
