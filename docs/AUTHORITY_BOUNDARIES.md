# MKPE Authority Boundaries (LAW-18)

Each component declares: **owns**, **never touches**, **sole interface**.

## `morse_kirby_core`

| | |
|--|--|
| **Owns** | Crypto primitives, `.mkpe` format, genesis certs, provenance/attestation types, audit log types, `system_health` schema |
| **Never touches** | Windows SCM, GUI frameworks, user config paths (callers supply paths) |
| **Sole interface** | Rust public API of the crate (`create_mkpe_bundle`, `MkpeArchive`, `SystemHealth`, etc.) |

## `mkpe` (CLI)

| | |
|--|--|
| **Owns** | User-facing CLI commands, exit codes, human/JSON report formatting |
| **Never touches** | Desktop UI state, Windows service control (except documenting it) |
| **Sole interface** | `mkpe` binary argv / stdout / exit codes |

## `mkpe_service`

| | |
|--|--|
| **Owns** | Background watch-path scans, ProgramData config consumption, audit JSONL, `health.json` writes |
| **Never touches** | egui/Slint UI, interactive dialogs, Genesis UX |
| **Sole interface** | Windows service `MKPEIntegrityService` + files under `C:\ProgramData\MKPE\` (`config.json`, `logs/`, `health.json`) |

## `mkpe_desktop`

| | |
|--|--|
| **Owns** | Protect/verify/genesis UX, vault inventory UI, user flash/status |
| **Never touches** | Reimplementing crypto (must call core), writing SLSA release provenance |
| **Sole interface** | Desktop binary UI actions; reads `health.json` for service liveness |

## `mkpe_tray` / `mkpe_ui`

| | |
|--|--|
| **Owns** | Tray / Slint presentation; tray reads `health.json` for liveness |
| **Never touches** | Core crypto internals beyond public APIs; inventing service status from logs |
| **Sole interface** | Their respective binaries |

## Desktop Genesis (LAW-16 declaration)

Desktop Genesis create + local `verify_genesis_file` is **self-attestation**.
Independent verification is CLI / release verifiers — see `docs/PRODUCT_SPEC.md`.

## Out of workspace (not product authority)

| Path | Status |
|------|--------|
| `attestation/`, `stego/` (dirs) | Historical / README; implementation lives in `core/src/` |
| `service/src/monitoring.rs` | Removed — was orphaned non-MKPE simulation |
| `docs/archive/` | Process scratch only (LAW-06) |
| `bindings/`, `web_deployment/`, `test_monitor/` | Non-workspace; not release subjects |
