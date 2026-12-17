"""Tests against disposable Home Assistant trees; no network or live HA."""
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from signed_gps_publisher import publisher as pub

REPO = "example/private-gps"
WEB = {
    "knaus-phone-wizard-v040.js": b"export const wizard = true;\n",
    "knaus-gps-routes-v040.js": b'import { wizard } from "./knaus-phone-wizard-v040.js";\n',
}


def data_for(version, web=None):
    return {
        "__init__.py": f"VERSION = {version!r}\n".encode(),
        "manifest.json": json.dumps({"domain": "knaus_routes", "version": version}).encode(),
        **(web or {}),
    }


def pack(version, files, repo=REPO):
    return json.dumps({
        "repo": repo, "sha": "a" * 40, "version": version,
        "files": {name: base64.b64encode(value).decode() for name, value in files.items()},
    }, sort_keys=True).encode()


class InstallerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.key = Path(temp.name) / "key"
        subprocess.run(["openssl", "genpkey", "-algorithm", "Ed25519", "-out", str(cls.key)], check=True)
        cls.public = subprocess.check_output(["openssl", "pkey", "-in", str(cls.key), "-pubout"], text=True)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.ha = self.base / "ha"
        self.live = self.ha / "custom_components" / "knaus_routes"
        self.live.mkdir(parents=True)
        for name, content in data_for("0.3.1").items():
            (self.live / name).write_bytes(content)
        (self.live / "archive.py").write_text("# preserve\n")
        self.backup = self.base / "backup"
        self.www = self.ha / "www"
        self.config = self.ha / "configuration.yaml"
        self.config.write_text("knaus_routes: {}\n")
        self.storage = self.ha / ".storage"
        self.storage.mkdir()
        (self.storage / "knaus_routes.sqlite3").write_bytes(b"fixture of existing archived positions")
        (self.storage / "lovelace_resources").write_bytes(b"fixture of existing Lovelace resource configuration")

    def snapshot(self):
        return {str(p.relative_to(self.ha)): hashlib.sha256(p.read_bytes()).hexdigest()
                for p in self.ha.rglob("*") if p.is_file() and not p.is_symlink()}

    def sign(self, raw):
        p = self.base / "payload"
        p.write_bytes(raw)
        return subprocess.check_output([
            "openssl", "pkeyutl", "-sign", "-rawin", "-in", str(p), "-inkey", str(self.key),
        ])

    def apply(self, *, write=False, version="0.4.0", files=None, bundle=None, sig=None, tag=None):
        raw = bundle or pack(version, files if files is not None else data_for(version, WEB))
        return pub.apply(self.ha, self.backup, raw, sig or self.sign(raw), self.public,
                         tag or pub.PREFIX + version, REPO, write)

    def test_simulation_never_creates_www_or_backups(self):
        before = self.snapshot()
        self.assertIn("simulación sin cambios", self.apply())
        self.assertEqual(self.snapshot(), before)
        self.assertFalse(self.www.exists())
        self.assertFalse(self.backup.exists())

    def test_write_only_changes_two_component_files_and_two_new_js(self):
        self.www.mkdir()
        (self.www / "knaus-gps-routes-v030.js").write_bytes(b"existing map")
        before = self.snapshot()
        self.assertIn("reinicio manual pendiente", self.apply(write=True))
        after = self.snapshot()
        altered = {path for path in after if after[path] != before.get(path)}
        self.assertEqual(altered, {f"www/{name}" for name in WEB} |
                         {f"custom_components/knaus_routes/{name}" for name in pub.NAMES})
        self.assertEqual({name: (self.www / name).read_bytes() for name in WEB}, WEB)
        backup = next(self.backup.iterdir())
        for name, content in data_for("0.3.1").items():
            self.assertEqual((backup / name).read_bytes(), content)
        self.assertFalse(list(self.www.glob(".knaus-gps-asset-*")))
        self.assertIn("ya instalada", self.apply(write=True))
        self.assertEqual(len(list(self.backup.iterdir())), 1)

    def test_write_creates_www_if_absent(self):
        self.apply(write=True)
        self.assertEqual({p.name for p in self.www.iterdir()}, set(WEB))
        self.assertEqual((self.www / next(iter(WEB))).stat().st_mode & 0o777, 0o644)

    def test_an_identical_existing_resource_is_reused_and_not_replaced(self):
        self.www.mkdir()
        name, body = next(iter(WEB.items()))
        target = self.www / name
        target.write_bytes(body)
        before = target.stat().st_ino
        self.apply(write=True)
        self.assertEqual(target.stat().st_ino, before)

    def test_wrong_content_collision_blocks_simulation_and_install(self):
        self.www.mkdir()
        name, body = next(iter(WEB.items()))
        target = self.www / name
        target.write_bytes(b"x" * len(body))
        before = self.snapshot()
        for write in (False, True):
            with self.assertRaises(pub.AssetConflict):
                self.apply(write=write)
        self.assertEqual(self.snapshot(), before)
        self.assertFalse(self.backup.exists())

    def test_refuses_symlink_for_www(self):
        elsewhere = self.base / "elsewhere"
        elsewhere.mkdir()
        self.www.symlink_to(elsewhere, target_is_directory=True)
        with self.assertRaises((pub.AssetConflict, OSError)):
            self.apply(write=True)
        self.assertEqual(list(elsewhere.iterdir()), [])

    def test_refuses_dangling_symlink_and_fifo_for_asset(self):
        self.www.mkdir()
        name = next(iter(WEB))
        path = self.www / name
        path.symlink_to(self.base / "missing")
        with self.assertRaises(pub.AssetConflict):
            self.apply(write=True)
        self.assertTrue(path.is_symlink())
        path.unlink()
        os.mkfifo(path)
        with self.assertRaises(pub.AssetConflict):
            self.apply(write=True)

    def test_wrong_signature_or_modified_web_bytes_never_written(self):
        files = data_for("0.4.0", WEB)
        before = pack("0.4.0", files)
        files[next(iter(WEB))] += b"// tampered"
        with self.assertRaisesRegex(ValueError, "firma no válida"):
            self.apply(write=True, files=files, sig=self.sign(before))
        self.assertFalse(self.www.exists())

    def test_signed_bundle_cannot_write_arbitrary_paths(self):
        files = data_for("0.4.0", {**WEB, "../../configuration.yaml": b"out of scope"})
        with self.assertRaisesRegex(ValueError, "no permitidos"):
            self.apply(write=True, files=files)
        self.assertFalse(self.www.exists())

    def test_signed_bundle_requires_both_assets_and_valid_utf8(self):
        one = list(WEB.items())[0]
        with self.assertRaisesRegex(ValueError, "incompletos"):
            self.apply(files=data_for("0.4.0", dict([one])))
        for malformed in (b"", b"bad\x00module", b"\xff"):
            with self.assertRaises(ValueError):
                self.apply(files=data_for("0.4.0", {**WEB, one[0]: malformed}))

    def test_other_repository_wrong_tag_or_unknown_new_version_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "fuera de alcance"):
            self.apply(bundle=pack("0.4.0", data_for("0.4.0", WEB), "example/other"))
        with self.assertRaisesRegex(ValueError, "no coinciden"):
            self.apply(tag=pub.PREFIX + "0.5.0")
        with self.assertRaisesRegex(ValueError, "no admitida"):
            self.apply(version="0.5.0", files=data_for("0.5.0"))

    def test_failure_after_first_write_removes_only_new_resources(self):
        self.www.mkdir()
        original = self.www / "preexisting.js"
        original.write_bytes(b"old")
        before = self.snapshot()
        adder = pub.add_asset
        first, second = WEB
        def fail_second(directory_fd, name, body, cleanup):
            if name == second:
                raise OSError("test injected second write failure")
            return adder(directory_fd, name, body, cleanup)
        with patch.object(pub, "add_asset", side_effect=fail_second), self.assertRaises(OSError):
            self.apply(write=True)
        self.assertFalse((self.www / first).exists())
        self.assertEqual(self.snapshot(), before)
        self.assertFalse(self.backup.exists())

    def test_failed_exchange_keeps_previous_component_and_removes_new_assets(self):
        before = self.snapshot()
        with patch.object(pub, "exchange", side_effect=OSError("test exchange failure")), self.assertRaises(OSError):
            self.apply(write=True)
        self.assertEqual(self.snapshot(), before)
        self.assertFalse(self.www.exists())
        self.assertEqual(len(list(self.backup.iterdir())), 1)

    def test_failed_exchange_does_not_remove_identical_preexisting_asset(self):
        self.www.mkdir()
        first = next(iter(WEB))
        path = self.www / first
        path.write_bytes(WEB[first])
        before = self.snapshot()
        with patch.object(pub, "exchange", side_effect=OSError("test exchange failure")), self.assertRaises(OSError):
            self.apply(write=True)
        self.assertEqual(self.snapshot(), before)

    def test_legacy_backend_bundle_does_not_require_www(self):
        files = data_for("0.3.2")
        self.assertIn("simulación", self.apply(version="0.3.2", files=files))
        self.assertIn("reinicio manual", self.apply(version="0.3.2", files=files, write=True))
        self.assertFalse(self.www.exists())
        self.assertEqual((self.live / "__init__.py").read_bytes(), files["__init__.py"])

    def test_scope_and_conflict_logging_do_not_leak_details(self):
        def error():
            raise pub.AssetConflict("secret token and exact raw file path")
        with self.assertRaisesRegex(pub.Diagnostic, "conflicto en www") as cm:
            pub.stage("Verificación", error)
        self.assertNotIn("secret", str(cm.exception))


if __name__ == "__main__":
    unittest.main()
