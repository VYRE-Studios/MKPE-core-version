# MKPE product release surface (SLSA Build L3)

Every **shipped product binary** is a subject of the multi-subject SLSA
provenance produced by `.github/workflows/release.yml` on `v*` tags.

## Subjects (all Build L3 when tag release is green)

| Artifact | Package | Features / notes |
|---|---|---|
| `mkpe-x86_64-pc-windows-msvc.exe` | `mkpe` | Software crypto; Linux cross (`cargo-xwin`) |
| `mkpe-x86_64-pc-windows-msvc-yubikey.exe` | `mkpe` | `--features yubikey` (no TPM); native Windows |
| `mkpe_desktop-x86_64-pc-windows-msvc.exe` | `mkpe_desktop` | Desktop vault/protect UI; native Windows |
| `mkpe_service-x86_64-pc-windows-msvc.exe` | `mkpe_service` | Integrity service; native Windows |
| `mkpe_tray-x86_64-pc-windows-msvc.exe` | `mkpe_tray` | Tray; native Windows |
| `mkpe_ui-x86_64-pc-windows-msvc.exe` | `mkpe_ui` | Slint UI; native Windows |
| `mkpe-product.intoto.jsonl` | — | Multi-subject L3 provenance for **all** of the above |

Provenance generator: `slsa-framework/slsa-github-generator`  
`generator_generic_slsa3.yml@v2.1.0`.

## TPM

`tss-esapi` does **not** build for Windows. Core/CLI **default features are
empty** (software Ed25519); TPM and YubiKey are opt-in (`--features tpm`,
`--features yubikey`). Release workflows may still pass `--no-default-features`
explicitly; that is redundant but safe. YubiKey is optional on the yubikey CLI
variant. Linux native TPM remains a source-build path, not a Windows release
subject.

## Local / unattested builds

`cargo build` / `cargo run` on a workstation is **not** L3. Only artifacts from
a green tag release with `slsa-verifier` PASS are Build L3.

## Verify any product binary

```bash
slsa-verifier verify-artifact \
  --provenance-path mkpe-product.intoto.jsonl \
  --source-uri github.com/VYRE-Studios/MKPE-core-version \
  --source-tag vX.Y.Z \
  mkpe_desktop-x86_64-pc-windows-msvc.exe
```

Or:

```powershell
mkpe verify-release .\mkpe_desktop-x86_64-pc-windows-msvc.exe `
  --source-tag vX.Y.Z --trust-policy .\trust_policy.json
```
