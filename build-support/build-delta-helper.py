import os
import subprocess
import sys
from pathlib import Path

root = Path(__file__).resolve().parent.parent
asset_dir = root / "build-support"
subprocess.run(
    [
        sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--onefile", "--windowed",
        "--name", "Clash-Verge-Diagnostics-Delta",
        "--paths", str(root / "tools" / "desktop-delta"),
        "--add-data", f"{asset_dir / 'delta-trusted-key.pem'}{os.pathsep}.",
        "--hidden-import", "cryptography.hazmat.primitives.asymmetric.ed25519",
        "--distpath", str(root / "target" / "diagnostics-helper"),
        "--workpath", str(root / "target" / "diagnostics-helper-build"),
        "--specpath", str(root / "target" / "diagnostics-helper-build"),
        str(asset_dir / "delta-helper.py"),
    ],
    check=True,
    cwd=root,
)
