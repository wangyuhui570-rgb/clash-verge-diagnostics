#!/usr/bin/env python3
"""Produce an AppDiag v1 signed manifest and lossless ADD/COPY APK delta."""

import argparse
import base64
import hashlib
import mmap
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import zipfile

MAGIC = b"FCDLT001"
MAX_APK = 300 * 1024 * 1024
MAX_OPS = 100_000
LOCAL_HEADER = struct.Struct("<4s5H3I2H")


def zip_payloads(path, contents):
    result = {}
    with zipfile.ZipFile(path) as archive:
        for info in archive.infolist():
            fields = LOCAL_HEADER.unpack_from(contents, info.header_offset)
            if fields[0] != b"PK\x03\x04":
                raise ValueError("missing ZIP local file header")
            offset = info.header_offset + LOCAL_HEADER.size + fields[-2] + fields[-1]
            size = info.compress_size
            if offset + size > len(contents):
                raise ValueError("ZIP payload exceeds file size")
            name = info.filename
            if name in result:
                raise ValueError("duplicate ZIP entry")
            result[name] = offset, size
    return result


def write_patch(base_path, target_path, output):
    if not all(0 < path.stat().st_size <= MAX_APK for path in (base_path, target_path)):
        raise ValueError("APK outside size limit")
    with base_path.open("rb") as b, target_path.open("rb") as t:
        with mmap.mmap(b.fileno(), 0, access=mmap.ACCESS_READ) as base:
            with mmap.mmap(t.fileno(), 0, access=mmap.ACCESS_READ) as target:
                base_entries = zip_payloads(base_path, base)
                target_entries = zip_payloads(target_path, target)
                copies = []
                for name, (end_offset, end_size) in target_entries.items():
                    if name not in base_entries or not end_size:
                        continue
                    old_offset, old_size = base_entries[name]
                    if old_size != end_size:
                        continue
                    with memoryview(base) as before, memoryview(target) as after:
                        if before[old_offset:old_offset + old_size] != after[end_offset:end_offset + end_size]:
                            continue
                    copies.append((end_offset, old_offset, end_size))
                copies.sort()
                merged = []
                for dst, src, size in copies:
                    if merged:
                        last_dst, last_src, last_size = merged[-1]
                        if dst < last_dst + last_size:
                            raise ValueError("overlapping ZIP payloads")
                        if dst == last_dst + last_size and src == last_src + last_size:
                            merged[-1] = last_dst, last_src, last_size + size
                            continue
                    merged.append((dst, src, size))
                if len(merged) * 2 + 1 > MAX_OPS:
                    raise ValueError("too many patch operations")

                def add(start, stop):
                    if stop > start:
                        output.write(struct.pack(">BI", 1, stop - start))
                        with memoryview(target) as view:
                            output.write(view[start:stop])

                output.write(MAGIC)
                cursor = 0
                for dst, src, size in merged:
                    add(cursor, dst)
                    output.write(struct.pack(">BII", 0, src, size))
                    cursor = dst + size
                add(cursor, len(target))
                output.write(b"\xff")


def file_info(path):
    with path.open("rb") as stream:
        return path.stat().st_size, hashlib.file_digest(stream, "sha256").hexdigest()


def make_release(base, target, package, base_version, target_version, key, out_dir):
    if not re.fullmatch(r"[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+", package):
        raise ValueError("invalid package name")
    if not 0 < base_version < target_version < 10**15:
        raise ValueError("version code must strictly increase")
    out_dir.mkdir(parents=True, exist_ok=True)
    patch_name = f"delta-{base_version}-{target_version}.fcd"
    with tempfile.TemporaryDirectory(prefix=".delta-", dir=out_dir) as temp:
        patch = Path(temp) / patch_name
        with patch.open("wb") as output:
            write_patch(base, target, output)
        base_size, base_sha = file_info(base)
        patch_size, patch_sha = file_info(patch)
        target_size, target_sha = file_info(target)
        if patch_size >= target_size:
            raise ValueError("patch is not smaller than target APK; use a separate full release")
        body = ("\n".join(map(str, [
            "FLCLASH-ANDROID-DELTA-1", package, base_version, target_version,
            base_size, patch_size, target_size, base_sha, patch_sha, target_sha, patch_name,
        ])) + "\n").encode("ascii")
        signature = subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", str(key)],
            input=body, capture_output=True, check=True,
        ).stdout
        manifest = Path(temp) / "android-delta.manifest"
        manifest.write_bytes(base64.b64encode(body) + b"\n" + base64.b64encode(signature) + b"\n")
        patch.replace(out_dir / patch_name)
        manifest.replace(out_dir / manifest.name)
    return patch_name, patch_size, target_size


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", type=Path, required=True)
    parser.add_argument("--target", type=Path, required=True)
    parser.add_argument("--package", required=True)
    parser.add_argument("--base-version", type=int, required=True)
    parser.add_argument("--target-version", type=int, required=True)
    parser.add_argument("--signing-key", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    name, size, target_size = make_release(
        args.base, args.target, args.package, args.base_version, args.target_version, args.signing_key, args.out,
    )
    print(f"{name}: {size:,} of {target_size:,} bytes ({100 * size / target_size:.1f}%)")


if __name__ == "__main__":
    main()
