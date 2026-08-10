# Commit signing (required on `main`)

Branch protection on `main` requires **verified** signed commits once
`required_signatures` is enabled.

## One-time setup (RedWoodOG / maintainers)

1. Generate an SSH key used only for **signing** (not necessarily for auth):

   ```powershell
   ssh-keygen -t ed25519 -f $env:USERPROFILE\.ssh\mkpe_commit_signing_ed25519 -C "mkpe-commit-signing"
   ```

2. GitHub → **Settings → SSH and GPG keys → New SSH key** → Key type **Signing Key**.
   Paste the contents of `mkpe_commit_signing_ed25519.pub`.

3. Local git config:

   ```powershell
   git config --global gpg.format ssh
   git config --global user.signingkey $env:USERPROFILE\.ssh\mkpe_commit_signing_ed25519
   git config --global commit.gpgsign true
   git config --global tag.gpgsign true
   ```

4. Confirm: `git commit -S -m "test"` then check the commit is **Verified** on GitHub.

A key was generated on the operator workstation at
`%USERPROFILE%\.ssh\mkpe_commit_signing_ed25519` during the Phase 3.1 rollout;
it must still be **uploaded** as a Signing Key for GitHub to mark commits verified.

## Tag protection

Repository ruleset **Protect release tags v\*** (active):

- Applies to `refs/tags/v*`
- Blocks tag update, deletion, and non-fast-forward retargeting for non-bypass actors
- Repository **admin** role may bypass (create/move tags for release operations)

## Branch protection summary

| Control | State |
|---|---|
| Required PR reviews | 1 + CODEOWNERS |
| Linear history | on |
| Force push / delete | off |
| Conversation resolution | required |
| Enforce admins | on (after rollout) |
| Required signed commits | on after Signing Key is on the account |

Until the Signing Key is uploaded, temporarily leave `required_signatures` off
or all pushes will be rejected as unverified.
