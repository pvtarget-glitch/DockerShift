"""Runs on the selected Docker host. Never send Docker's argv over SSH."""
import json
import subprocess as sp
import sys

AUTH, LAYOUT, ACCESS, BOOT = 21, 22, 23, 24
cid, mode, container_script = sys.argv[1:]
if mode not in ("check", "dump", "target") or len(cid) < 12 or not all(c in "0123456789abcdef" for c in cid):
    sys.exit(ACCESS)

def declared_pass(args):
    # Never expand a shell string, look inside a config file or inspect /proc.
    if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
        raise ValueError()
    matches = [i for i, a in enumerate(args) if a.lower() == "--requirepass"]
    if any(a.lower().startswith("--requirepass=") for a in args):
        raise ValueError()
    if not matches:
        return b"\n"
    if len(matches) != 1 or matches[0] + 1 >= len(args):
        raise ValueError()
    if args[0].rsplit("/", 1)[-1] not in ("redis-server", "valkey-server") and not args[0].startswith("--"):
        raise ValueError()
    value = args[matches[0] + 1]
    if not value or any(c in value for c in "\0\r\n"):
        raise ValueError()
    return value.encode("utf-8") + b"\n"

try:
    args = sp.check_output(
        ["docker", "inspect", "--type", "container", "-f", "{{json .Config.Cmd}}", cid],
        stderr=sp.DEVNULL,
    )
    auth = declared_pass(json.loads(args))
    # Only the selected container receives the value, on stdin. The command line
    # (including the SSH command), child environment, journal and stderr are clean.
    rc = sp.run(
        ["docker", "exec", "-i", cid, "sh", "-eu", "-c", container_script, "dockshift", mode],
        input=auth,
        stdout=None if mode == "dump" else sp.DEVNULL,
        stderr=sp.DEVNULL,
    ).returncode
except (ValueError, UnicodeError):
    rc = AUTH
except (OSError, sp.SubprocessError):
    rc = ACCESS
if mode == "check":
    print({0:"ready", AUTH:"auth", LAYOUT:"layout", BOOT:"unavailable"}.get(rc, "access"))
    sys.exit(0)
sys.exit(rc if rc in (0, AUTH, LAYOUT, BOOT) else ACCESS)
