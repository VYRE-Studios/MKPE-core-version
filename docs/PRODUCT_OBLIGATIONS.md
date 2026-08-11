# MKPE Product Obligations

**Authority:** obligation catalog under the single product norm
`docs/PRODUCT_SPEC.md` (LAW-12).  
**Law binding:** LAW-07 (ID + MUST + site + falsifier).  
**Evidence:** LAW-19 — every CI test job records `commit` + UTC timestamp in
`test-evidence.txt` (see `.github/workflows/ci.yml`).

When code and this document disagree, one is wrong; resolution is a dated commit
under the obligation ID.

---

## DESK — Desktop protect / folders / vault / genesis

| ID | MUST | Enforcement site | Falsifier |
|----|------|------------------|-----------|
| DESK-PROT-01 | Protecting a file MUST write a `.mkpe` sidecar and verify MUST succeed until the artifact is tampered; after tamper, verify MUST fail. | `ui_desktop/src/engine.rs` `protect_path` / `verify_path` | `desk_prot_01_file_protect_verify_tamper_fails` |
| DESK-PROT-02 | Protecting a directory MUST cover nested files; verify MUST report ≥2 proofs when ≥2 files exist. | `ui_desktop/src/engine.rs` `protect_path` / `verify_path` | `desk_prot_02_directory_protect_verify_roundtrip` |
| DESK-FOLD-01 | Folder protect MUST produce ≥3 proofs for a 3-file tree; tampering a nested leaf MUST fail closed on verify. | `ui_desktop/src/engine.rs` `protect_path` / `verify_path` | `desk_fold_01_folder_protect_verify_nested_tamper_fails` |
| DESK-GEN-01 | Genesis scan MUST write `GENESIS.mkpe.json` + sidecar; creator signature MUST verify; cert MUST name the scanned files. | `ui_desktop/src/engine.rs` `scan_with_genesis` / `verify_genesis_file` | `desk_gen_01_genesis_certificate_and_sidecar` |
| DESK-GEN-02 | Creator signature MUST cover `file_manifest` (and artifact metadata); post-sign manifest mutation MUST fail verify. | `core/src/genesis.rs` `canonical_payload` / `verify_creator_signature` | `test_signature_fails_if_file_manifest_tampered` |
| DESK-VAULT-01 | Workspace init MUST create the default vault directory, README marker, and persisted keypair path. | `ui_desktop/src/engine.rs` `ensure_initialized_workspace` / `load_or_create_keypair` | `desk_vault_01_workspace_marker_and_keypair` |
| DESK-IO-01 | Vault JSON and desktop config writes MUST return `Err` on I/O failure (no swallowed `let _ =` on the write path). | `secrets_vault::save_vault`, `MkpeApp::save_config` | `desk_io_01_save_vault_reports_write_failure` |
| DESK-IO-02 | Protect / verify UI handlers MUST surface `Result` errors into `last_status` or `flash` (never discard with `let _ =`). | `secrets_vault::show_vault_ui`, `MkpeApp::protect_path_ui` / `verify_path_ui` | `desk_io_02_protect_failure_sets_last_status` |
| DESK-KEY-01 | If keypair load/create fails, the vault MUST enter degraded mode and MUST refuse protect/verify/genesis (no silent ephemeral signing key). | `secrets_vault::SecretsVault::new` / `require_ready` | `desk_key_01_degraded_vault_refuses_protect` |

## CORE — Feature matrix

| ID | MUST | Enforcement site | Falsifier |
|----|------|------------------|-----------|
| CORE-FEAT-01 | Default features of `morse_kirby_core` and `mkpe` MUST be empty (software-only); `tpm` / `yubikey` MUST be opt-in. | `core/Cargo.toml`, `cli/Cargo.toml` | CI job `windows-software-default` runs `cargo test -p morse_kirby_core` and `cargo test -p mkpe_desktop` **without** `--no-default-features` |
| CORE-FEAT-02 | Desktop MUST depend on core with `default-features = false` (or equivalent software-only link). | `ui_desktop/Cargo.toml` | Static review + same CI job links `mkpe_desktop` |

## SVC — Service health (LAW-14)

| ID | MUST | Enforcement site | Falsifier |
|----|------|------------------|-----------|
| SVC-HEALTH-01 | Service MUST publish `mkpe.system_health/v1` to `health.json`; unknown schema MUST fail parse; fresh Running/Degraded MUST report alive within max age. | `core/src/system_health.rs`, `service` `publish_health_snapshot` | `health_01_roundtrip_and_alive`, `health_01_unknown_schema_fails`, `health_01_stale_not_alive` |

## CI — Evidence binding

| ID | MUST | Enforcement site | Falsifier |
|----|------|------------------|-----------|
| CI-EVID-01 | Every CI test job MUST record git commit hash, a machine UTC timestamp, and `dirty=false` **before** tests run (artifacts under `$RUNNER_TEMP`, not the worktree). Dirty trees at bind time MUST fail. Suite tests MUST honor `MKPE_EVIDENCE_DIRTY` from that bind. | `.github/workflows/ci.yml` | Artifact `test-evidence.txt` contains `commit=`, `time=`, `dirty=false`; tests `ci_evid_01_emits_commit_and_timestamp` print the same binding |

---

## Coverage note (checklist #1)

Pass counts alone are not coverage. Report form:

`obligations covered: N of M` where M is the rows in this file that have a named
falsifier implemented and green under the recorded commit.
