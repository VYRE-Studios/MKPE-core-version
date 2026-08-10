# Release binary feature matrix

## Official SLSA L3 artifact (always shipped)

| Field | Value |
|---|---|
| Name | `mkpe-x86_64-pc-windows-msvc.exe` |
| Builder | Linux `ubuntu-24.04` + `cargo-xwin` |
| Features | **none** (`--no-default-features`) |
| Crypto | Software Ed25519 (`ed25519-dalek`) |
| Provenance | `generator_generic_slsa3.yml@v2.1.0` |

This is the binary consumers should verify with `slsa-verifier` /
`mkpe verify-release`.

## Why not TPM + YubiKey in the default release?

| Feature | Dependency | Cross-compile to Windows from Linux | Native Windows MSVC |
|---|---|---|---|
| Software signing | always on | yes | yes |
| **YubiKey** (`challenge_response`) | optional | often painful (USB HID) | **yes** (feature `yubikey`) |
| **TPM 2.0** (`tss-esapi`) | optional | **no** — Linux TSS only | **no** — `tss-esapi-sys` rejects `windows` targets |

**OBSERVED (2026-08-10):** `cargo check -p morse_kirby_core --features tpm` on
Windows fails: *Compilation target (x86_64, windows) is not part of the
supported tuples* (`tss-esapi-sys`).

So a “full-featured” Windows release **cannot** honestly include TPM with the
current stack. YubiKey can ship as a **second** attested artifact from a
native `windows-latest` job when enabled in CI.

## Optional: YubiKey-enabled Windows artifact

When the release workflow’s `build-windows-native` job is present:

| Field | Value |
|---|---|
| Name | `mkpe-x86_64-pc-windows-msvc-yubikey.exe` |
| Builder | GitHub-hosted `windows-latest` |
| Features | `yubikey` only (no `tpm`) |
| Provenance | same generator, multi-subject or second attestation |

Local builds with hardware:

```powershell
# Windows: YubiKey feature only
cargo build -p mkpe --release --no-default-features --features yubikey

# Linux with real TPM device
cargo build -p mkpe --release --features tpm,yubikey
```

## Product vs release SLSA

Hardware keys sign **user content** (vault / notary). Release SLSA proves
**how the mkpe binary was built**. They are independent trust paths.
