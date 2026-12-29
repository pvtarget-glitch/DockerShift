#!/usr/bin/env python3
"""Offline synthetic regression checks for the publication/packaging boundary."""
import hashlib
import importlib.util
import pathlib
import shutil
import subprocess
import tarfile
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("prepublication", ROOT / "scripts/prepublication.py")
pre = importlib.util.module_from_spec(spec)
assert spec.loader
spec.loader.exec_module(pre)


def fake_elf(machine=62, interpreter=False):
    """Only a synthetic ELF header for package-guard tests, not a built binary."""
    b = bytearray(128)
    b[:4] = b"\x7fELF"
    b[4:6] = b"\x02\x01"
    b[16:18] = (3).to_bytes(2, "little")
    b[18:20] = machine.to_bytes(2, "little")
    b[32:40] = (64).to_bytes(8, "little")
    b[54:56] = (56).to_bytes(2, "little")
    b[56:58] = (1).to_bytes(2, "little")
    b[64:68] = (3 if interpreter else 1).to_bytes(4, "little")
    return bytes(b)


class PublicationTests(unittest.TestCase):
    def test_locked_bundle_and_paths(self):
        manifest, paths = pre.load_bundle(ROOT)
        self.assertIn("LICENSE", paths)
        self.assertIn("THIRD_PARTY_NOTICES.md", paths)
        self.assertIn("licenses/manifest.json", paths)
        self.assertEqual(len(manifest["packages"]), len(pre.lock_packages(ROOT)))
        self.assertEqual(set(manifest["target_graphs"]), set(pre.GRAPH_TARGETS))
        pre.check_tracked_paths(ROOT, require_git=True)

    def test_private_paths_and_gitignore(self):
        prohibited = (
            ".env", "nested/.env.production", ".dockshift-state/dockshift/jobs/id.json",
            ".dockshift-data/dockshift/logs/run.log", ".dockshift-config/dockshift/profiles.json",
            ".dockshift-backups/project-files.tgz", ".dockshift-reports/report.json",
            ".local/state/dockshift/backups/op/pg.dump", "nested/dockshift/logs/run.log",
            ".ssh/id_ed25519", "nested/id_ed25519_dockshift.pub",
            "db.rdb", "test.sqlite3-wal", "backup.sql.gz", "private.key",
            "project.tar.gz", "backups/manifest.json", "reports/operation.json",
            "RESTORE-CHECK.txt", "target/debug/dockshift", ".work/test", ".tui-captures/ui.svg",
        )
        permitted = (
            ".env.example", "nested/.env.example", "Cargo.lock", "LICENSE",
            "licenses/manifest.json", "docs/screenshots/01-hosts.svg",
            "tests/ci/source-scope.py",
        )
        for path in prohibited:
            self.assertTrue(pre.forbidden_path(path), path)
            checked = subprocess.run(
                ["git", "-C", str(ROOT), "check-ignore", "--no-index", "-q", path],
                check=False,
            )
            self.assertEqual(checked.returncode, 0, path)
        for path in permitted:
            self.assertFalse(pre.forbidden_path(path), path)
            checked = subprocess.run(
                ["git", "-C", str(ROOT), "check-ignore", "--no-index", "-q", path],
                check=False,
            )
            self.assertEqual(checked.returncode, 1, path)

    def test_force_added_private_files_fail(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            for name in (".env", ".dockshift-state/dockshift/jobs/id.json", "backup.dump"):
                p = root / name
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("synthetic-test-only")
            subprocess.run(["git", "-C", d, "add", "-f", "."], check=True)
            with self.assertRaisesRegex(ValueError, "3 prohibited tracked"):
                pre.check_tracked_paths(root, require_git=True)

    def test_allowlisted_archive_and_staged_notices(self):
        _, paths = pre.load_bundle(ROOT)
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            # Do not touch the actual checkout. The fake credential remains outside the archive.
            for relative in paths:
                p = root / relative
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes((ROOT / relative).read_bytes())
            for name in ("Cargo.toml", "Cargo.lock"):
                shutil.copyfile(ROOT / name, root / name)
            (root / ".env").write_text("SYNTHETIC_TEST_ONLY=not-a-real-credential\n")
            backup = root / ".dockshift-state" / "dockshift" / "backups"
            backup.mkdir(parents=True)
            (backup / "project-files.tgz").write_text("synthetic-backup-marker")
            binary = root / "dockshift"
            binary.write_bytes(fake_elf())
            binary.chmod(0o700)
            out = root / "packages"
            out.mkdir()
            archive, checksum = pre.package_archive(root, "x86_64-unknown-linux-musl", binary, out, paths)
            self.assertEqual(
                checksum.read_text().split()[0],
                hashlib.sha256(archive.read_bytes()).hexdigest(),
            )
            with tarfile.open(archive, "r:gz") as t:
                entries = t.getmembers()
                self.assertEqual(set(x.name for x in entries), {"dockshift", *paths})
                self.assertTrue(all(x.isfile() for x in entries))
                self.assertNotIn(".env", t.getnames())
                self.assertNotIn(".dockshift-state", t.getnames())
                self.assertEqual(t.getmember("dockshift").mode, 0o755)
            second = root / "repeat"
            second.mkdir()
            again, _ = pre.package_archive(root, "x86_64-unknown-linux-musl", binary, second, paths)
            self.assertEqual(archive.read_bytes(), again.read_bytes())
            with self.assertRaisesRegex(ValueError, "overwrite"):
                pre.package_archive(root, "x86_64-unknown-linux-musl", binary, out, paths)
            third = root / "rejected"
            third.mkdir()
            binary.write_bytes(fake_elf(machine=183))
            with self.assertRaisesRegex(ValueError, "architecture"):
                pre.package_archive(root, "x86_64-unknown-linux-musl", binary, third, paths)
            binary.write_bytes(fake_elf(interpreter=True))
            with self.assertRaisesRegex(ValueError, "not static"):
                pre.package_archive(root, "x86_64-unknown-linux-musl", binary, third, paths)
            self.assertEqual(list(third.iterdir()), [])
            staged = root / "staged"
            staged.mkdir()
            pre.stage_notices(root, staged, paths)
            self.assertEqual(
                set(x.relative_to(staged).as_posix() for x in staged.rglob("*") if x.is_file()),
                set(paths),
            )
            # A modified legal text must never be accepted as the reviewed bundle.
            p = root / next(x for x in paths if x.startswith("licenses/texts/"))
            p.write_bytes(p.read_bytes() + b"\nsynthetic-tamper")
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                pre.load_bundle(root)


if __name__ == "__main__":
    unittest.main()
