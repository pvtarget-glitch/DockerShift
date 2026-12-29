#!/usr/bin/env python3
"""Check private-to-public boundaries and build allowlisted, licensed packages.

Run from a trusted checkout. This helper never reads or packages operational
state, credentials, migration reports or databases, and never publishes files.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tarfile
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[1]
TOOLCHAIN = "1.87.0"
RELEASE_TARGETS = (
    "x86_64-unknown-linux-musl",
    "aarch64-unknown-linux-musl",
    "x86_64-apple-darwin",
    "aarch64-apple-darwin",
)
GRAPH_TARGETS = RELEASE_TARGETS + ("x86_64-unknown-linux-gnu",)
MANIFEST = "licenses/manifest.json"
TOP_LEVEL_NOTICES = ("LICENSE", "THIRD_PARTY_NOTICES.md")
STATE_COMPONENTS = {
    ".ssh", ".dockshift", ".dockshift-state", ".dockshift-data",
    ".dockshift-config", ".dockshift-backups", ".dockshift-reports",
}
PRIVATE_SUFFIXES = (
    ".pem", ".key", ".ppk", ".p12", ".pfx", ".dump", ".rdb",
    ".sqlite", ".sqlite3", ".db", ".sql.gz", ".sql.zst", ".backup",
    ".tar.gz", ".tar.xz", ".tar.bz2", ".tgz", ".tar", ".zip",
    ".7z", ".rar",
)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_regular(root: Path, relative: str) -> bytes:
    """Fail closed on symlinks or paths outside the checked-out project."""
    parts = PurePosixPath(relative)
    if parts.is_absolute() or ".." in parts.parts or not parts.parts:
        raise ValueError(f"unsafe bundle path: {relative}")
    p = root
    for part in parts.parts:
        p = p / part
        if p.is_symlink():
            raise ValueError(f"symlink in bundle path: {relative}")
    if not p.is_file():
        raise ValueError(f"missing regular bundle file: {relative}")
    return p.read_bytes()


def forbidden_path(relative: str) -> bool:
    p = PurePosixPath(relative.lower())
    if not p.parts or p.is_absolute() or ".." in p.parts:
        return True
    name = p.name
    if any(part in STATE_COMPONENTS for part in p.parts):
        return True
    if p.parts[0] in {"target", ".work", ".tui-captures", "backups", "reports"}:
        return True
    if any(
        p.parts[i] == "dockshift" and p.parts[i + 1] in {
            "jobs", "backups", "logs", "profiles.json",
        }
        for i in range(len(p.parts) - 1)
    ):
        return True
    if name == ".env" or (name.startswith(".env.") and name != ".env.example"):
        return True
    if name in {"authorized_keys", "known_hosts", "restore-check.txt"}:
        return True
    if re.fullmatch(r"id_(?:rsa|dsa|ecdsa|ed25519)(?:[_.-].*)?", name):
        return True
    if name.endswith(PRIVATE_SUFFIXES) or name.endswith((".sqlite-wal", ".sqlite-shm", ".sqlite3-wal", ".sqlite3-shm", ".db-wal", ".db-shm")):
        return True
    return False


def check_tracked_paths(root: Path, require_git: bool = False) -> None:
    git = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "--show-toplevel"],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=False,
    )
    if git.returncode or Path(os.fsdecode(git.stdout.rstrip(b"\n"))).resolve() != root.resolve():
        if require_git:
            raise ValueError("prepublication history/path checks require the repository checkout")
        return
    tracked = subprocess.check_output(["git", "-C", str(root), "ls-files", "-z"])
    bad = [os.fsdecode(p) for p in tracked.split(b"\0") if p and forbidden_path(os.fsdecode(p))]
    if bad:
        # Never inspect file contents or echo private filenames into CI logs.
        raise ValueError(
            f"{len(bad)} prohibited tracked operational/private path(s); "
            "inspect git status/ls-files locally, remove from the intended publication "
            "and audit history before sharing"
        )


def package_key(name: str, version: str) -> str:
    return f"{name}@{version}"


def lock_packages(root: Path) -> dict[str, dict]:
    lock = tomllib.loads(read_regular(root, "Cargo.lock").decode("utf-8"))
    packages: dict[str, dict] = {}
    for item in lock["package"]:
        if not item.get("source"):
            if item["name"] != "dockshift":
                raise ValueError("local dependency requires a new license review")
            continue
        if item["source"] != "registry+https://github.com/rust-lang/crates.io-index" or not re.fullmatch(r"[a-f0-9]{64}", item.get("checksum", "")):
            raise ValueError("unreviewed dependency source or checksum")
        key = package_key(item["name"], item["version"])
        packages[key] = {"name": item["name"], "version": item["version"], "source": item["source"], "checksum": item["checksum"]}
    return packages


def graph_from_cargo_tree(text: str) -> dict[str, list[str]]:
    """Collect actual normal/build edges and enabled features, no dev edges."""
    graph: dict[str, set[str]] = {}
    for line in text.splitlines():
        p, sep, features = line.partition("|")
        m = re.match(r"^([A-Za-z0-9_-]+) v([^\s]+)(?: \(.+\))?$", p.strip())
        if not sep or not m:
            raise ValueError("unrecognized cargo tree output")
        if m.group(1) == "dockshift":
            continue
        key = package_key(*m.groups())
        graph.setdefault(key, set()).update(x for x in features.split(",") if x)
    return {key: sorted(values) for key, values in sorted(graph.items())}


def verify_current_graph(root: Path, manifest: dict, target: str) -> None:
    if target not in GRAPH_TARGETS:
        raise ValueError("unsupported package/CI graph target")
    version = subprocess.check_output(["rustc", "--version"], text=True).split()
    if len(version) < 2 or version[1] != TOOLCHAIN:
        raise ValueError(f"official packages require pinned Rust {TOOLCHAIN}")
    output = subprocess.check_output(
        ["cargo", "tree", "--locked", "--target", target, "--edges", "normal,build",
         "--prefix", "none", "--no-dedupe", "--format", "{p}|{f}"],
        cwd=root, text=True,
    )
    graph = graph_from_cargo_tree(output)
    if graph != manifest["target_graphs"][target]:
        raise ValueError(
            "resolved package/feature graph changed from the audited license bundle; "
            "review the graph and regenerate notices before distributing"
        )


def load_bundle(root: Path = ROOT) -> tuple[dict, list[str]]:
    config = tomllib.loads(read_regular(root, "Cargo.toml").decode("utf-8"))
    if config["package"].get("license") != "MIT" or config["package"].get("publish") is not False:
        raise ValueError("project must declare MIT and remain non-publishable to crates.io")
    data = json.loads(read_regular(root, MANIFEST))
    if data["schema"] != 1 or data["toolchain"] != TOOLCHAIN:
        raise ValueError("review the license bundle for this packaging toolchain")
    if data["project_version"] != config["package"]["version"]:
        raise ValueError("review the license manifest for this project version")
    if data["cargo_lock_sha256"] != sha256(read_regular(root, "Cargo.lock")):
        raise ValueError("Cargo.lock changed: regenerate and audit the license bundle")
    expected = lock_packages(root)
    actual = {}
    if set(data["target_graphs"]) != set(GRAPH_TARGETS):
        raise ValueError("missing release/CI target graph")
    if set(data["rust_std_archive_sha256"]) != set(GRAPH_TARGETS) or any(
        not re.fullmatch(r"[a-f0-9]{64}", digest)
        for digest in data["rust_std_archive_sha256"].values()
    ):
        raise ValueError("missing verified Rust standard-library component provenance")
    if not re.fullmatch(r"[a-f0-9]{64}", data["rustc_archive_sha256"]):
        raise ValueError("missing Rust compiler component provenance")
    files = data["files"]
    referenced = set()
    for item in data["packages"]:
        key = package_key(item["name"], item["version"])
        if key in actual:
            raise ValueError("duplicate crate in license manifest")
        actual[key] = {k: item[k] for k in ("name", "version", "source", "checksum")}
        if not item["declared_license"] or not item["selected_license"] or not item["notices"]:
            raise ValueError("incomplete dependency license coverage")
        for record in item["notices"]:
            path = record["path"]
            if files.get(path) != record["sha256"]:
                raise ValueError("inconsistent dependency license reference")
            referenced.add(path)
    if actual != expected:
        raise ValueError("license inventory does not cover every locked registry dependency")
    for graph in data["target_graphs"].values():
        if not graph or not set(graph) <= set(expected):
            raise ValueError("unreviewed or empty platform dependency graph")
        for features in graph.values():
            if features != sorted(set(features)):
                raise ValueError("invalid feature inventory")
    for record in data["runtime_notices"]:
        path = record["path"]
        if files.get(path) != record["sha256"]:
            raise ValueError("inconsistent runtime notice reference")
        referenced.add(path)
    if not data["runtime_notices"]:
        raise ValueError("missing Rust/native runtime attributions")
    if referenced != set(files):
        raise ValueError("unreferenced or missing notice bundle files")
    for candidate in TOP_LEVEL_NOTICES:
        if data["top_level_sha256"].get(candidate) != sha256(read_regular(root, candidate)):
            raise ValueError(f"top-level notice changed: {candidate}")
    for path, digest in files.items():
        if not path.startswith("licenses/") or path == MANIFEST:
            raise ValueError("notice reference is outside allowlisted license directory")
        if sha256(read_regular(root, path)) != digest:
            raise ValueError(f"notice digest mismatch: {path}")
    # Prevent an overlooked local file from silently entering an archive.
    actual_files = {
        x.relative_to(root).as_posix()
        for x in (root / "licenses").rglob("*")
        if x.is_file() or x.is_symlink()
    }
    if actual_files != set(files) | {MANIFEST}:
        raise ValueError("unexpected file(s) in the license bundle tree")
    return data, [*TOP_LEVEL_NOTICES, MANIFEST, *sorted(files)]


def safe_output_directory(path: Path) -> Path:
    p = path.absolute()
    if p.is_symlink() or not p.is_dir():
        raise ValueError("output must be an existing regular directory")
    return p


def stage_notices(root: Path, output: Path, paths: list[str]) -> None:
    output = safe_output_directory(output)
    # This is deliberately separate from arbitrary operational files.
    for relative in paths:
        data = read_regular(root, relative)
        p = output
        for part in PurePosixPath(relative).parts[:-1]:
            p = p / part
            if p.is_symlink() or (p.exists() and not p.is_dir()):
                raise ValueError("unsafe notice staging path")
            p.mkdir(exist_ok=True)
        dst = output / relative
        with dst.open("xb") as f:
            f.write(data)


def tar_entry(tar: tarfile.TarFile, name: str, data: bytes, mode: int) -> None:
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mode = mode
    info.uid = info.gid = info.mtime = 0
    tar.addfile(info, io.BytesIO(data))


def package_archive(root: Path, target: str, binary: Path, output: Path, paths: list[str]) -> tuple[Path, Path]:
    if target not in RELEASE_TARGETS:
        raise ValueError("unsupported distribution target")
    if binary.name != "dockshift" or binary.is_symlink() or not binary.is_file():
        raise ValueError("binary must be a regular dockshift executable")
    data = binary.read_bytes()
    if not data:
        raise ValueError("empty binary")
    if target.endswith("linux-musl") and data[:4] != b"\x7fELF":
        raise ValueError("Linux archive requires an ELF executable")
    if target.endswith("apple-darwin") and data[:4] not in (
        b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe",
    ):
        raise ValueError("macOS archive requires a Mach-O executable")
    # Verify single-architecture ELF/Mach-O headers, not only filenames.
    if target.endswith("linux-musl"):
        if (len(data) < 20 or data[4] != 2 or data[5] != 1
                or int.from_bytes(data[18:20], "little") != (62 if target.startswith("x86_64") else 183)):
            raise ValueError("Linux binary architecture does not match package target")
        if len(data) < 64 or int.from_bytes(data[16:18], "little") not in (2, 3):
            raise ValueError("not a Linux executable")
        offset = int.from_bytes(data[32:40], "little")
        entsize = int.from_bytes(data[54:56], "little")
        count = int.from_bytes(data[56:58], "little")
        if not count or entsize < 56 or offset + entsize * count > len(data):
            raise ValueError("invalid ELF program-header table")
        if any(int.from_bytes(data[offset+i*entsize:offset+i*entsize+4], "little") == 3
               for i in range(count)):
            raise ValueError("Linux distribution binary is not static (PT_INTERP present)")
    elif data[:4] == b"\xcf\xfa\xed\xfe":
        if len(data) < 8 or int.from_bytes(data[4:8], "little") != (
            0x01000007 if target.startswith("x86_64") else 0x0100000C
        ):
            raise ValueError("macOS binary architecture does not match package target")
    else:
        raise ValueError("official macOS packages use single-architecture little-endian Mach-O")
    output = safe_output_directory(output)
    archive = output / f"dockshift-{target}.tar.gz"
    checksum = output / f"dockshift-{target}.sha256"
    if archive.exists() or archive.is_symlink() or checksum.exists() or checksum.is_symlink():
        raise ValueError("refusing to overwrite an existing archive or checksum")
    expected = {"dockshift": sha256(data)}
    temp = tempfile.NamedTemporaryFile(prefix=".dockshift-package-", dir=output, delete=False)
    tmp = Path(temp.name)
    committed_archive = False
    committed_checksum = False
    try:
        # A fixed allowlist prevents including .env, backups, logs or XDG state.
        with temp:
            with gzip.GzipFile(fileobj=temp, filename="", mode="wb", mtime=0) as compressed:
                with tarfile.open(fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT) as tar:
                    tar_entry(tar, "dockshift", data, 0o755)
                    for relative in paths:
                        content = read_regular(root, relative)
                        expected[relative] = sha256(content)
                        tar_entry(tar, relative, content, 0o644)
            temp.flush()
            os.fsync(temp.fileno())
        with tarfile.open(tmp, "r:gz") as tar:
            observed = {}
            for entry in tar.getmembers():
                if not entry.isfile() or entry.name in observed:
                    raise ValueError("nonregular or duplicate archive member")
                f = tar.extractfile(entry)
                if f is None:
                    raise ValueError("missing archive member bytes")
                observed[entry.name] = sha256(f.read())
                if entry.mode != (0o755 if entry.name == "dockshift" else 0o644):
                    raise ValueError("unexpected archive permissions")
            if observed != expected:
                raise ValueError("generated archive does not match the licensed allowlist")
        digest = sha256(tmp.read_bytes())
        # Hard-link the fully verified temporary archive; do not overwrite.
        os.link(tmp, archive)
        committed_archive = True
        with checksum.open("x", encoding="ascii", newline="\n") as f:
            committed_checksum = True
            f.write(f"{digest}  {archive.name}\n")
        if sha256(archive.read_bytes()) != digest:
            raise ValueError("committed archive digest changed")
    except Exception:
        if committed_checksum:
            checksum.unlink(missing_ok=True)
        if committed_archive:
            archive.unlink(missing_ok=True)
        raise
    finally:
        tmp.unlink(missing_ok=True)
    return archive, checksum


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("check", help="verify licenses and tracked private-path guard")
    check.add_argument("--require-git", action="store_true")
    check.add_argument("--target", choices=GRAPH_TARGETS)
    stage = sub.add_parser("stage-notices", help="copy only verified notices into an internal artifact directory")
    stage.add_argument("--output", required=True, type=Path)
    package = sub.add_parser("package", help="build a verified, allowlisted binary tarball and SHA256")
    package.add_argument("--target", required=True, choices=RELEASE_TARGETS)
    package.add_argument("--binary", required=True, type=Path)
    package.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        manifest, paths = load_bundle(ROOT)
        check_tracked_paths(ROOT, getattr(args, "require_git", False))
        if args.command == "check":
            if args.target:
                verify_current_graph(ROOT, manifest, args.target)
            print(f"PASS MIT, {len(manifest['packages'])} locked dependency notices, "
                  f"{len(manifest['runtime_notices'])} runtime notices, tracked private-path guard")
        elif args.command == "stage-notices":
            stage_notices(ROOT, args.output, paths)
            print(f"PASS staged {len(paths)} verified notice files")
        elif args.command == "package":
            verify_current_graph(ROOT, manifest, args.target)
            archive, checksum = package_archive(ROOT, args.target, args.binary, args.output, paths)
            print(f"PASS archive and checksum: {archive.name}, {checksum.name}")
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        print(f"prepublication check refused: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
