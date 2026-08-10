# Verifying MKPE release artifacts

MKPE tag releases ship **SLSA Build Level 3** provenance from
`slsa-framework/slsa-github-generator` (`generator_generic_slsa3.yml@v2.1.0`).

## Assets (typical)

| Asset | Notes |
|---|---|
| `mkpe-x86_64-pc-windows-msvc.exe` | Software-only baseline (Linux cross-build) |
| `mkpe-x86_64-pc-windows-msvc-yubikey.exe` | Native Windows + `yubikey` feature (no TPM) |
| `mkpe-multiple.intoto.jsonl` | Multi-subject provenance (both digests) |
| `trust_policy.json` | Defaults for `mkpe verify-release` |

See `docs/RELEASE_FEATURES.md` for why TPM is not in Windows releases.

## Path A: `slsa-verifier` (authoritative)

```bash
slsa-verifier verify-artifact \
  --provenance-path mkpe-multiple.intoto.jsonl \
  --source-uri github.com/VYRE-Studios/MKPE-core-version \
  --source-tag v1.4.0 \
  mkpe-x86_64-pc-windows-msvc.exe
```

Repeat for the yubikey-named binary (same provenance file).

## Path B: `mkpe verify-release` (wrapper)

Requires `slsa-verifier` on `PATH`.

```powershell
mkpe verify-release .\mkpe-x86_64-pc-windows-msvc.exe `
  --source-tag v1.4.0 `
  --trust-policy .\trust_policy.json `
  --json
```

Exit codes: `0` ok · `2` verification failed · `5` missing inputs/tool · `1` other.

## Trust policy

Committed at repo root as `trust_policy.json` (also attached to releases):

- `source_uri` — repository for slsa-verifier
- `allowed_builders` — must appear in verifier output
- `allowed_tag_pattern` — semver-ish `vMAJOR.MINOR.PATCH…`

## Phase 4 / not claimed

| Item | Status |
|---|---|
| Bit-identical rebuild of PE binary | **Not claimed** — digest-replica only re-hashes the *same* artifact |
| RFC 3161 timestamps | Deferred (Sigstore/Rekor already timestamps keyless material) |
| Self-hosted dual builder | Deferred (Path C in `docs/SLSA_PLAN.md`) |

## Further reading

- `docs/SLSA_PLAN.md`
- `docs/security/KEY_ROTATION.md`
- `docs/security/COMMIT_SIGNING.md`
- `SECURITY.md`
