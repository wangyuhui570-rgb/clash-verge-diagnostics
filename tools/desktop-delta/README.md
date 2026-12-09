# Signed desktop deltas

A delta is an optional, smaller download for the **same platform and architecture**.
Keep the exact prior installer. The patch reconstructs the new installer next to
it; it never launches an installer, modifies the installed app, or writes over
an existing file. Keep both full installers available. The previous installed
binary is not a substitute for the previous installer bundle.

Use Python 3.10+ and either the optional `cryptography` Python package or OpenSSL
3+ on PATH. The packaged helper bundles the Python backend when available.
Keep the Ed25519 **private key outside the repository** and establish the public
key through the trusted full distribution before accepting deltas. Never
accept a new verification key supplied by a patch or downloaded from the same
unverified release as the patch. Test keys below are for local development only.

```sh
openssl genpkey -algorithm ED25519 -out private.pem
openssl pkey -in private.pem -pubout -out public.pem
python3 tools/desktop-delta/delta.py create --base old.exe --target new.exe \
  --signing-key private.pem --output update.cvdelta
python3 tools/desktop-delta/delta.py apply --base old.exe --patch update.cvdelta \
  --trusted-key public.pem --output reconstructed.exe
python3 -B -m unittest discover -s tools/desktop-delta -v
```

To force a specific OpenSSL executable, pass `--openssl /path/to/openssl` before
the subcommand or set the `OPENSSL` environment variable. For a Python wrapper,
the entry point is `apply_patch(base, patch, trusted_key, output, openssl=None)`.
The patch contains a signed, versioned manifest that binds exact base, payload
and target lengths and SHA-256 hashes. The verified output should still go
through the platform's normal installer verification. This is an opt-in,
external patch tool, not a replacement for Tauri's signed full auto-update
channel.

Some compressed installer builds change too many bytes to benefit from binary
deltas. Creation rejects artifacts that are not smaller than the full installer;
a rejected patch, absent or mismatched base, or unverifiable key means download
the full installer's verified release instead.
