import base64
import hashlib
import io
from pathlib import Path
import random
import struct
import subprocess
import tempfile
import unittest
import zipfile

from android_delta import MAGIC, make_release, write_patch


def unpack_patch(base, bits):
    assert bits.read(8) == MAGIC
    target = bytearray()
    while True:
        op = bits.read(1)
        if op == b"\xff":
            assert bits.read() == b""
            return target
        if op == b"\x00":
            offset, size = struct.unpack(">II", bits.read(8))
            target.extend(base[offset:offset + size])
        elif op == b"\x01":
            size, = struct.unpack(">I", bits.read(4))
            target.extend(bits.read(size))
        else:
            raise AssertionError("bad opcode")


class ApkDeltaTest(unittest.TestCase):
    def test_moved_compressed_payload_round_trips_and_is_small(self):
        unchanged = random.Random(1).randbytes(262144)
        with tempfile.TemporaryDirectory() as temp:
            base, target = [Path(temp) / f"{n}.apk" for n in ("base", "target")]
            with zipfile.ZipFile(base, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("unused.dat", "old")
                archive.writestr("unchanged.bin", unchanged)
            with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("new-padding.dat", "new" * 1000)
                archive.writestr("unchanged.bin", unchanged)
                archive.comment = b"target trailer"
            data = io.BytesIO()
            write_patch(base, target, data)
            self.assertLess(len(data.getvalue()), target.stat().st_size // 10)
            data.seek(0)
            self.assertEqual(unpack_patch(base.read_bytes(), data), target.read_bytes())
            directory = Path(temp)
            key, pubkey = (directory / name for name in ("key.pem", "public.pem"))
            subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", key], check=True)
            subprocess.run(["openssl", "pkey", "-in", key, "-pubout", "-out", pubkey], check=True)
            name, _, _ = make_release(base, target, "io.example.test", 1, 2, key, directory)
            manifest, signature = (directory / "android-delta.manifest").read_bytes().splitlines()
            body, sig_file = base64.b64decode(manifest), directory / "signature"
            sig_file.write_bytes(base64.b64decode(signature))
            self.assertIn(hashlib.sha256(target.read_bytes()).hexdigest().encode(), body)
            self.assertIn(name.encode(), body)
            result = subprocess.run(
                ["openssl", "dgst", "-sha256", "-verify", pubkey, "-signature", sig_file],
                input=body, capture_output=True,
            )
            self.assertEqual(result.returncode, 0)
            altered = body.replace(b"\n1\n2\n", b"\n1\n3\n")
            invalid = subprocess.run(
                ["openssl", "dgst", "-sha256", "-verify", pubkey, "-signature", sig_file],
                input=altered, capture_output=True,
            )
            self.assertNotEqual(invalid.returncode, 0)

    def test_incompressible_all_new_target_is_not_published(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            base, target = [directory / f"{n}.apk" for n in ("base", "target")]
            for path, data in ((base, b"abc"), (target, b"def")):
                with zipfile.ZipFile(path, "w") as archive:
                    archive.writestr("resource", data)
            with self.assertRaisesRegex(ValueError, "patch is not smaller"):
                make_release(base, target, "io.example.test", 1, 2, directory / "no-key", directory)
            self.assertFalse((directory / "android-delta.manifest").exists())


if __name__ == "__main__":
    unittest.main()
