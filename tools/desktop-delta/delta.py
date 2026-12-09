#!/usr/bin/env python3
"""Create and apply signed, local-only binary deltas for exact release artifacts."""
import argparse
import hashlib
import json
import mmap
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import zlib

try:
    from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
except ImportError:
    serialization = None

MAGIC = b"CVDELTA1"
PURPOSE = "clash-verge-diagnostics-release-delta-v1"
U32 = struct.Struct(">I")
RANGES = struct.Struct(">QI")
LITERAL = struct.Struct(">II")
SIGNATURE_BYTES = 64
MAX_MANIFEST = 4096
MAX_BYTES = 2 * 1024**3
MIN_CHUNK = 4096
MAX_CHUNK = 128 * 1024
ANCHOR = re.compile(rb"\x00[\x00-\x03]")
FIELDS = {"purpose", "base_size", "base_sha256", "target_size", "target_sha256",
          "payload_size", "payload_sha256"}


class DeltaError(Exception):
    """Invalid/unusable patch; the caller should use the verified full installer."""


def read_exact(stream, n):
    data = stream.read(n)
    if len(data) != n:
        raise DeltaError("Truncated delta.")
    return data


def check_file_size(file):
    size = os.fstat(file.fileno()).st_size
    if not 0 < size <= MAX_BYTES:
        raise DeltaError("Installer/patch size is outside the supported range.")
    return size


def chunks(data):
    i = 0
    end = len(data)
    while i < end:
        limit = min(i + MAX_CHUNK, end)
        anchor = ANCHOR.search(data, min(i + MIN_CHUNK, limit), limit)
        j = anchor.end() if anchor else limit
        yield i, data[i:j]
        i = j


def sha(data):
    return hashlib.sha256(data).hexdigest()


def file_sha(stream):
    digest = hashlib.sha256()
    for block in iter(lambda: stream.read(1024 * 1024), b""):
        digest.update(block)
    return digest.hexdigest()


def run_openssl(openssl, *args):
    try:
        result = subprocess.run([openssl, *map(str, args)], capture_output=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise DeltaError("Cannot run OpenSSL 3+; install it or use the cryptography backend.") from e
    if result.returncode:
        raise DeltaError("Signature operation failed; check the key or use the full installer.")
    return result.stdout


def sign(data, key, directory, openssl):
    if openssl is None and serialization is not None:
        try:
            private = serialization.load_pem_private_key(key.read_bytes(), password=None)
        except (TypeError, ValueError, UnsupportedAlgorithm) as e:
            raise DeltaError("Invalid Ed25519 signing key.") from e
        if not isinstance(private, Ed25519PrivateKey):
            raise DeltaError("Use an Ed25519 signing key.")
        return private.sign(data)
    openssl = openssl or "openssl"
    manifest = directory / "manifest"
    manifest.write_bytes(data)
    sig = run_openssl(openssl, "pkeyutl", "-sign", "-inkey", key, "-rawin", "-in", manifest)
    if len(sig) != SIGNATURE_BYTES:
        raise DeltaError("Use an Ed25519 signing key.")
    return sig


def verify(data, signature, key, directory, openssl):
    if openssl is None and serialization is not None:
        try:
            public = serialization.load_pem_public_key(key.read_bytes())
            if not isinstance(public, Ed25519PublicKey):
                raise DeltaError("Use a trusted Ed25519 public key.")
            public.verify(signature, data)
        except (TypeError, ValueError, InvalidSignature, UnsupportedAlgorithm) as e:
            raise DeltaError("Signature verification failed; use the verified full installer.") from e
        return
    openssl = openssl or "openssl"
    pub = run_openssl(openssl, "pkey", "-pubin", "-in", key, "-text_pub", "-noout")
    if not pub.startswith(b"ED25519 Public-Key:"):
        raise DeltaError("Use a trusted Ed25519 public key.")
    manifest = directory / "manifest"
    sig = directory / "signature"
    manifest.write_bytes(data)
    sig.write_bytes(signature)
    run_openssl(openssl, "pkeyutl", "-verify", "-pubin", "-inkey", key, "-rawin",
                "-in", manifest, "-sigfile", sig)


def manifest(data):
    def unique(pairs):
        out = dict(pairs)
        if len(out) != len(pairs):
            raise DeltaError("Duplicate manifest field.")
        return out

    try:
        record = json.loads(data, object_pairs_hook=unique)
    except (UnicodeError, ValueError, RecursionError) as e:
        raise DeltaError("Invalid manifest.") from e
    if not isinstance(record, dict) or set(record) != FIELDS or record["purpose"] != PURPOSE:
        raise DeltaError("Wrong update format.")
    for field in ("base", "target", "payload"):
        size, digest = record[f"{field}_size"], record[f"{field}_sha256"]
        if type(size) is not int or not 0 < size <= MAX_BYTES:
            raise DeltaError("Invalid manifest size.")
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise DeltaError("Invalid manifest digest.")
    return record


def transfer(source, destination, size, digest=None):
    n = size
    while n:
        block = read_exact(source, min(n, 1024 * 1024))
        destination.write(block)
        if digest is not None:
            digest.update(block)
        n -= len(block)


def publish(temp, output):
    # An atomic link into the same filesystem cannot overwrite an existing file.
    os.link(temp, output)


def make_delta(base, target, key, output, openssl):
    with base.open("rb") as base_fp, target.open("rb") as target_fp:
        base_size, target_size = check_file_size(base_fp), check_file_size(target_fp)
        with (mmap.mmap(base_fp.fileno(), 0, access=mmap.ACCESS_READ) as src,
              mmap.mmap(target_fp.fileno(), 0, access=mmap.ACCESS_READ) as dst,
              tempfile.TemporaryDirectory(prefix=".cvdelta-", dir=output.parent) as temp):
            directory = Path(temp)
            body = directory / "payload"
            table = {}
            for offset, block in chunks(src):
                table.setdefault(hashlib.sha256(block).digest(), offset)
            with body.open("wb") as out:
                for _, block in chunks(dst):
                    offset = table.get(hashlib.sha256(block).digest())
                    if offset is not None and src[offset:offset + len(block)] == block:
                        out.write(b"C" + RANGES.pack(offset, len(block)))
                    else:
                        compressed = zlib.compress(block, 6)
                        out.write(b"L" + LITERAL.pack(len(compressed), len(block)))
                        out.write(compressed)
            payload_size = body.stat().st_size
            with body.open("rb") as stream:
                payload_sha = file_sha(stream)
            record = dict(purpose=PURPOSE, base_size=base_size, base_sha256=sha(src),
                          target_size=target_size, target_sha256=sha(dst),
                          payload_size=payload_size, payload_sha256=payload_sha)
            data = json.dumps(record, separators=(",", ":"), sort_keys=True).encode("ascii")
            bundle_size = len(MAGIC) + U32.size + len(data) + SIGNATURE_BYTES + payload_size
            if bundle_size >= target_size:
                raise DeltaError("Delta is not smaller; distribute the full installer.")
            sig = sign(data, key, directory, openssl)
            bundle = directory / "bundle"
            with bundle.open("wb") as out, body.open("rb") as stream:
                out.write(MAGIC + U32.pack(len(data)) + data + sig)
                transfer(stream, out, payload_size)
                out.flush()
                os.fsync(out.fileno())
            publish(bundle, output)
            return bundle_size, target_size


def apply_patch(base, patch, trusted_key, output, openssl=None):
    """Verify and reconstruct a local delta; never overwrite or run the output."""
    base, patch, trusted_key, output = map(Path, (base, patch, trusted_key, output))
    with (patch.open("rb") as bundle, base.open("rb") as base_fp,
          tempfile.TemporaryDirectory(prefix=".cvdelta-", dir=output.parent) as temp):
        directory = Path(temp)
        bundle_size, base_size = check_file_size(bundle), check_file_size(base_fp)
        if read_exact(bundle, len(MAGIC)) != MAGIC:
            raise DeltaError("Not a Clash Verge delta.")
        manifest_len = U32.unpack(read_exact(bundle, U32.size))[0]
        if not 0 < manifest_len <= MAX_MANIFEST:
            raise DeltaError("Invalid manifest length.")
        signed_data = read_exact(bundle, manifest_len)
        signature = read_exact(bundle, SIGNATURE_BYTES)
        verify(signed_data, signature, trusted_key, directory, openssl)
        record = manifest(signed_data)
        if bundle_size - bundle.tell() != record["payload_size"]:
            raise DeltaError("Incorrect patch size.")
        if base_size != record["base_size"] or file_sha(base_fp) != record["base_sha256"]:
            raise DeltaError("Wrong base installer. Download the verified full installer.")
        body = directory / "payload"
        digest = hashlib.sha256()
        with body.open("wb") as out:
            transfer(bundle, out, record["payload_size"], digest)
        if digest.hexdigest() != record["payload_sha256"]:
            raise DeltaError("Patch content is corrupt.")
        staged = directory / "target"
        total = 0
        digest = hashlib.sha256()
        with staged.open("wb") as out, body.open("rb") as stream:
            for op in iter(lambda: stream.read(1), b""):
                if op == b"C":
                    offset, count = RANGES.unpack(read_exact(stream, RANGES.size))
                    if not 0 < count <= MAX_CHUNK or offset + count > base_size:
                        raise DeltaError("Invalid copy range.")
                    base_fp.seek(offset)
                    block = read_exact(base_fp, count)
                elif op == b"L":
                    compressed, count = LITERAL.unpack(read_exact(stream, LITERAL.size))
                    if not 0 < count <= MAX_CHUNK or not 0 < compressed <= MAX_CHUNK + 200:
                        raise DeltaError("Invalid literal size.")
                    decoder = zlib.decompressobj()
                    block = decoder.decompress(read_exact(stream, compressed), count + 1)
                    if not decoder.eof or decoder.unused_data or len(block) != count:
                        raise DeltaError("Invalid compressed literal.")
                else:
                    raise DeltaError("Unknown delta operation.")
                total += len(block)
                if total > record["target_size"]:
                    raise DeltaError("Reconstruction exceeded expected size.")
                out.write(block)
                digest.update(block)
            if total != record["target_size"] or digest.hexdigest() != record["target_sha256"]:
                raise DeltaError("Reconstructed installer failed integrity verification.")
            out.flush()
            os.fsync(out.fileno())
        publish(staged, output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openssl", default=os.environ.get("OPENSSL"),
                        help="Force an OpenSSL 3+ executable instead of bundled cryptography.")
    commands = parser.add_subparsers(dest="operation", required=True)
    create = commands.add_parser("create", help="Create a signed delta.")
    apply = commands.add_parser("apply", help="Reconstruct without installing.")
    for command in (create, apply):
        command.add_argument("--base", type=Path, required=True)
        command.add_argument("--output", type=Path, required=True)
    create.add_argument("--target", type=Path, required=True)
    create.add_argument("--signing-key", type=Path, required=True)
    apply.add_argument("--patch", type=Path, required=True)
    apply.add_argument("--trusted-key", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.output.exists() or args.output.is_symlink():
            raise DeltaError("Output already exists; choose a new filename.")
        if args.operation == "create":
            size, full = make_delta(args.base, args.target, args.signing_key,
                                    args.output, args.openssl)
            print(f"Delta created: {size} bytes ({size / full:.1%} of full installer).")
        else:
            apply_patch(args.base, args.patch, args.trusted_key, args.output, args.openssl)
            print("Installer reconstructed and verified; not run.")
    except (DeltaError, OSError, ValueError, zlib.error) as err:
        print(f"{err}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
