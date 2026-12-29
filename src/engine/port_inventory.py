"""Return only occupied host transport/port pairs; never unrelated container metadata."""
import json
import subprocess
import sys

def run(*args):
    return subprocess.check_output(args, stderr=subprocess.DEVNULL, text=True, timeout=30)

def main():
    occupied = set()
    for line in run("ss", "-H", "-tuln").splitlines():
        fields = line.split()
        if len(fields) < 6 or fields[0] not in ("tcp", "udp", "sctp"):
            raise ValueError("unrecognized listeners")
        port = fields[4].rsplit(":", 1)[-1]
        if not port.isdecimal() or not 1 <= int(port) <= 65535:
            raise ValueError("unrecognized listener port")
        occupied.add((fields[0], int(port)))
    ids = run("docker", "ps", "-q").split()
    if len(ids) > 10000:
        raise ValueError("too many containers")
    for cid in ids:
        if not cid.isalnum():
            raise ValueError("invalid container id")
        data = json.loads(run("docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cid))
        for endpoint, bindings in (data or {}).items():
            proto = endpoint.rsplit("/", 1)[-1]
            for binding in bindings or []:
                port = str(binding["HostPort"])
                if proto not in ("tcp", "udp", "sctp") or not port.isdecimal() or not 1 <= int(port) <= 65535:
                    raise ValueError("unrecognized Docker binding")
                occupied.add((proto, int(port)))
    print(json.dumps(sorted(occupied), separators=(",", ":")))

try:
    main()
except Exception:
    # Never include subprocess stderr, names, credentials or arbitrary values.
    sys.exit(1)
