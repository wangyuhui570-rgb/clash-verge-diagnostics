import os
import importlib.util
from pathlib import Path
import random
import shutil
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("delta.py")
OPENSSL = os.environ.get("OPENSSL") or shutil.which("openssl")


@unittest.skipUnless(OPENSSL, "OpenSSL 3 is required")
class DeltaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        version = subprocess.check_output([OPENSSL, "version"], text=True)
        if not version.startswith("OpenSSL ") or int(version.split()[1].split(".")[0]) < 3:
            raise unittest.SkipTest("OpenSSL 3 is required")

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.key, self.pub, self.patch, self.base, self.target, self.restored = [
            root / p for p in ("key.pem", "pub.pem", "update.cvdelta", "old.exe", "next.exe", "restored.exe")
        ]
        subprocess.run([OPENSSL, "genpkey", "-algorithm", "ED25519", "-out", self.key], check=True)
        subprocess.run([OPENSSL, "pkey", "-in", self.key, "-pubout", "-out", self.pub], check=True)
        data = random.Random(34).randbytes(2 * 1024 * 1024)
        self.base.write_bytes(data)
        self.target.write_bytes(data[:870000] + b"42 changed bytes" * 2 + data[870001:])

    def cmd(self, operation, *flags):
        return subprocess.run([sys.executable, SCRIPT, "--openssl", OPENSSL, operation,
                               "--base", self.base, *flags], capture_output=True, text=True)

    def create(self):
        return self.cmd("create", "--target", self.target, "--signing-key", self.key,
                        "--output", self.patch)

    def apply(self, key=None):
        return self.cmd("apply", "--patch", self.patch, "--trusted-key", key or self.pub,
                        "--output", self.restored)

    def test_shifted_bytes_roundtrip_and_real_savings(self):
        result = self.create()
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertLess(self.patch.stat().st_size, self.target.stat().st_size // 5)
        result = self.apply()
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(self.target.read_bytes(), self.restored.read_bytes())

    def test_wrong_base_fails_without_writing(self):
        self.assertEqual(0, self.create().returncode)
        with self.base.open("r+b") as base:
            base.write(b"x")
        result = self.apply()
        self.assertIn("Wrong base", result.stderr)
        self.assertEqual(2, result.returncode)
        self.assertFalse(self.restored.exists())

    def test_corrupt_patch_fails_without_writing(self):
        self.assertEqual(0, self.create().returncode)
        with self.patch.open("r+b") as p:
            p.seek(-1, os.SEEK_END)
            last = p.read(1)
            p.seek(-1, os.SEEK_END)
            p.write(bytes([last[0] ^ 32]))
        result = self.apply()
        self.assertIn("corrupt", result.stderr)
        self.assertEqual(2, result.returncode)
        self.assertFalse(self.restored.exists())

    def test_wrong_key_and_tampered_signed_manifest_rejected(self):
        self.assertEqual(0, self.create().returncode)
        other = self.pub.with_stem("other")
        k = self.key.with_stem("other-private")
        subprocess.run([OPENSSL, "genpkey", "-algorithm", "ED25519", "-out", k], check=True)
        subprocess.run([OPENSSL, "pkey", "-in", k, "-pubout", "-out", other], check=True)
        self.assertEqual(2, self.apply(other).returncode)
        self.assertFalse(self.restored.exists())
        with self.patch.open("r+b") as p:
            p.seek(16)
            old = p.read(1)
            p.seek(16)
            p.write(bytes([old[0] ^ 1]))
        self.assertEqual(2, self.apply().returncode)
        self.assertFalse(self.restored.exists())

    def test_existing_file_never_overwritten(self):
        self.assertEqual(0, self.create().returncode)
        self.restored.write_bytes(b"leave this file alone")
        self.assertEqual(2, self.apply().returncode)
        self.assertEqual(b"leave this file alone", self.restored.read_bytes())

    @unittest.skipUnless(importlib.util.find_spec("cryptography"), "Optional cryptography backend")
    def test_bundled_crypto_and_openssl_interoperate(self):
        self.assertEqual(0, self.create().returncode)
        import delta
        delta.apply_patch(self.base, self.patch, self.pub, self.restored)
        self.assertEqual(self.target.read_bytes(), self.restored.read_bytes())
        self.patch.unlink()
        self.restored.unlink()
        delta.make_delta(self.base, self.target, self.key, self.patch, None)
        self.assertEqual(0, self.apply().returncode)
        self.assertEqual(self.target.read_bytes(), self.restored.read_bytes())

    def test_large_patch_not_published(self):
        self.target.write_bytes(random.Random(35).randbytes(self.base.stat().st_size))
        result = self.create()
        self.assertIn("not smaller", result.stderr)
        self.assertEqual(2, result.returncode)
        self.assertFalse(self.patch.exists())


if __name__ == "__main__":
    unittest.main()
