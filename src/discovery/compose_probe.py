"""Read only selected config files within the project and stream a private archive.
The probe is executed only during a confirmed migration, before stopping writers.
No resolved values, file names outside the project or credentials are diagnostic output.
"""
import io
import json
import pathlib
import sys
import tarfile

root = pathlib.Path(sys.argv[1]).resolve(strict=True)
files = [(p, True) for p in sys.argv[2:]] + [(".env", False)]
# Recent Compose can leave env_file unresolved while interpolating the paths.
# The legacy fallback is config --no-interpolate (or an empty model if even
# that is unsupported). Never evaluate arbitrary variable or shell strings.
raw = sys.stdin.buffer.read(8 * 1024 * 1024 + 1)
if len(raw) > 8 * 1024 * 1024:
    sys.exit(1)
model = json.loads(raw)
for service in model.get("services", {}).values():
    for item in service.get("env_file", []):
        path = item if isinstance(item, str) else item["path"]
        if "$" not in path:
            files.append((path, item.get("required", True) if isinstance(item, dict) else True))

items = {}
size = 0
for path, required in files:
    # Absolute env files or traversal are not portable. The actual probe
    # will fail closed rather than copy out-of-project content.
    rel = pathlib.PurePosixPath(path)
    if rel.is_absolute() or ".." in rel.parts or not rel.parts:
        sys.exit(2)
    name = str(rel)
    try:
        actual = (root / name).resolve(strict=True)
    except FileNotFoundError:
        if required:
            sys.exit(2)
        continue
    actual.relative_to(root)
    if not actual.is_file():
        sys.exit(2)
    if name not in items:
        with actual.open("rb") as f:
            data = f.read(16 * 1024 * 1024 - size + 1)
        size += len(data)
        if size > 16 * 1024 * 1024:
            sys.exit(2)
        items[name] = data
# No directory permissions, hardlinks or symlink targets from source metadata.
with tarfile.open(fileobj=sys.stdout.buffer, mode="w|gz") as t:
    for name, data in items.items():
        member = tarfile.TarInfo(name)
        member.mode = 0o600
        member.size = len(data)
        t.addfile(member, io.BytesIO(data))
