"""Read the resolved Compose JSON on its own host. Emit only planner fields."""
import hashlib
import hmac
import json
import re
import sys

raw = sys.stdin.buffer.read(8 * 1024 * 1024 + 1)
if len(raw) > 8 * 1024 * 1024:
    sys.exit(1)
model = json.loads(raw)
version, key = sys.argv[1:3]
remaps = json.loads(sys.argv[3]) if len(sys.argv) > 3 else []
if version.startswith("v"):
    version = version[1:]
key = bytes.fromhex(key)

# Exact cross-version contract verified against the official compose-go
# implementations and CLI binaries. v2.32.1 serializes zero/false as absent,
# v5.8.1 serializes true (OptOut.IsZero()) as absent. Do not equate false
# with true or guess semantics for an unverified version.
default = {"2.32.1": False, "5.8.1": True}.get(version)
if default is not None:
    for service in model["services"].values():
        for mount in service.get("volumes", []):
            if mount.get("type") == "bind" and isinstance(mount.get("bind"), dict):
                mount["bind"].setdefault("create_host_path", default)

def fingerprint(value):
    canonical = json.dumps(value, sort_keys=True, ensure_ascii=True,
                           separators=(",", ":"), allow_nan=False).encode()
    return hmac.new(key, canonical, hashlib.sha256).hexdigest()

result = {"services": {}, "networks": {}, "volumes": {}}
def only(obj, keys):
    return {k: obj[k] for k in keys if k in obj}

for name, service in model["services"].items():
    selected = only(service, ["image", "scale"])
    for k in ("profiles", "devices", "volumes_from"):
        if isinstance(service.get(k), list):
            selected[k] = []
    for k in ("container_name", "network_mode"):
        if isinstance(service.get(k), str):
            selected[k] = "present"
    selected["deploy"] = only(service.get("deploy") or {}, ["replicas"])
    selected["ports"] = []
    port_fields = {"target", "published", "host_ip", "protocol", "mode"}
    for p in service.get("ports", []):
        q = only(p, port_fields)
        q["_simple"] = set(p) <= port_fields
        selected["ports"].append(q)
    selected["volumes"] = [only(m, ["type", "source", "target", "read_only"]) for m in service.get("volumes", [])]
    result["services"][name] = selected
for kind in ("volumes", "networks"):
    for name, value in (model.get(kind) or {}).items():
        value = value or {}
        selected = only(value, ["name", "external", "driver"])
        if isinstance(value.get("driver_opts"), dict):
            selected["driver_opts"] = {}
        result[kind][name] = selected
# Apply only the preconfirmed published number to the source-side canonical
# model used for equality. The original, redacted topology above remains
# unchanged. No masks or lossy comparison of unrelated fields.
for remap in remaps:
    b = remap["binding"]
    p = model["services"][b["service"]]["ports"][b["index"]]
    if set(p) - {"target", "published", "host_ip", "protocol", "mode"}:
        sys.exit(1)
    if (str(p.get("published")) != str(b["published"]) or
        p.get("target") != b["target"] or p.get("host_ip") != b.get("host_ip") or
        p.get("protocol") != b.get("protocol") or p.get("mode") != b.get("mode") or
        not b["simple"] or b["host_ip"] not in ("127.0.0.1", "::1") or
        not 20000 <= remap["new_port"] <= 59999):
        sys.exit(1)
    p["published"] = str(remap["new_port"]) if isinstance(p["published"], str) else remap["new_port"]

# Differences are named only by fixed field groups and safe service IDs.
# The transient comparison MACs are not logged, saved or rendered.
sections = {}
service_groups = {
    "image/build": ("image", "build", "platform", "pull_policy"),
    "command": ("entrypoint", "command", "working_dir"),
    "environment": ("environment", "env_file"),
    "mounts": ("volumes", "tmpfs", "volumes_from"),
    "network/ports": ("networks", "network_mode", "ports", "expose", "extra_hosts", "dns"),
    "security": ("user", "cap_add", "cap_drop", "security_opt", "privileged", "read_only", "devices"),
    "startup": ("depends_on", "healthcheck", "restart", "deploy", "init"),
}
grouped_keys = {k for keys in service_groups.values() for k in keys}
for name, service in model["services"].items():
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}", name):
        sys.exit(1)
    for group, keys in service_groups.items():
        sections[f"service {name}: {group}"] = fingerprint({k: service[k] for k in keys if k in service})
    sections[f"service {name}: other settings"] = fingerprint({k:v for k,v in service.items() if k not in grouped_keys})
top = ("name", "networks", "volumes", "secrets", "configs")
for k in top:
    sections[k] = fingerprint({k:model[k]} if k in model else {})
sections["other Compose settings"] = fingerprint({k:v for k,v in model.items() if k not in top and k != "services"})

print(json.dumps({"digest":fingerprint(model), "sections":sections, "topology":result}, separators=(",",":")))
