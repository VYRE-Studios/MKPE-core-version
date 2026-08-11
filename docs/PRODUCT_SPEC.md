<!--
  LAW-12 — ONE NORMATIVE PRODUCT DOCUMENT for MKPE.

  When this file and code disagree, one is wrong; resolution is a dated commit
  under the affected obligation ID in docs/PRODUCT_OBLIGATIONS.md.

  Subordinate specs (not competing norms):
    - docs/PRODUCT_OBLIGATIONS.md  — MUST obligations + falsifiers (LAW-07)
    - docs/format_spec_v1.0.md     — .mkpe binary format
    - docs/SLSA_PLAN.md            — release / Build L3 roadmap
    - docs/AUTHORITY_BOUNDARIES.md — LAW-18 component boundaries
    - docs/RELEASE_FEATURES.md     — shipped release surface

  Process scratch and status reports live under docs/archive/ (LAW-06).
-->

# MKPE Product Spec

**Status:** normative  
**Tip authority:** git history of this file + `docs/PRODUCT_OBLIGATIONS.md`

## What MKPE is

MKPE is DNA-tagging provenance for every byte created: a trust engine that proves
artifacts are authentic, unchanged, and traceable via `.mkpe` bundles (SHA-256
proofs, Ed25519 signatures, manifests) and optional Genesis birth certificates.

## Product surface (Windows-first)

| Component | Role |
|-----------|------|
| `morse_kirby_core` | Cryptographic library (software-default; TPM/YubiKey opt-in) |
| `mkpe` | CLI sign / verify / attest |
| `mkpe_desktop` | Protect / verify / genesis / vault UI |
| `mkpe_service` | Background integrity scans + `health.json` gauge |
| `mkpe_tray` / `mkpe_ui` | Tray / Slint UI |

Tagged release binaries are Build L3 only when the release workflow +
`slsa-verifier` pass. Local `cargo build` is not L3.

## Acceptance

Product readiness is reported as **obligations covered: N of M** from
`docs/PRODUCT_OBLIGATIONS.md`, never as a bare pass count.

## Declared nondeterminism (LAW-15)

- Genesis `nonce` / wall-clock `created_at` are intentionally nondeterministic;
  they are recorded in the certificate and covered by the creator signature.
- UUID `manifest_id` values are not reproducible across bundles.

## Checker vs checked (LAW-16)

**Desktop Genesis is local self-attestation, not independent third-party
verification.** The same desktop/engine process may create a Genesis certificate
and call `verify_genesis_file` as a local consistency check. That does **not**
claim an independent checker.

Independent verification of `.mkpe` / release artifacts is the CLI /
`slsa-verifier` / release-trust path — separate binaries and code paths from
desktop Genesis creation.

## Acceptance thresholds (LAW-11)

No numeric UX or latency thresholds are claimed for the desktop product surface.
Acceptance gates are binary obligation falsifiers (this catalog) and, for tagged
releases, `slsa-verifier` exit 0. Thresholds are not derived from pilot data
because none are asserted.

## Watched failing (LAW-09)

Every obligation falsifier MUST fail for its named reason before it is trusted
green. Intended fail modes are recorded in `docs/PRODUCT_OBLIGATIONS.md`
(column / section “Intended fail”). New falsifiers land only after that reason
has been observed once (local or CI log) under the obligation ID.

## Observability (LAW-14)

Service publishes `mkpe.system_health/v1` at
`C:\ProgramData\MKPE\health.json` (and `%LOCALAPPDATA%\MKPE\health.json` when
writable). Desktop and tray read that file for service liveness — not log-file
guesswork.
