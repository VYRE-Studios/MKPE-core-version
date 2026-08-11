//! BUILD_LAWS evidence + feature obligations (CI-EVID-01, CORE-FEAT-01).

fn evidence_commit() -> String {
    for key in ["MKPE_EVIDENCE_COMMIT", "GITHUB_SHA"] {
        if let Ok(v) = std::env::var(key) {
            if !v.is_empty() {
                return v;
            }
        }
    }
    std::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".into())
}

/// CI-EVID-01 — bind this suite run to commit + machine UTC time (printed raw).
#[test]
fn ci_evid_01_emits_commit_and_timestamp() {
    let commit = evidence_commit();
    let time = std::env::var("MKPE_EVIDENCE_TIME").unwrap_or_else(|_| {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        format!("unix:{secs}")
    });
    let dirty = evidence_dirty();
    eprintln!(
        "MKPE_TEST_EVIDENCE package=morse_kirby_core commit={commit} time={time} dirty={dirty}"
    );
    assert!(!commit.is_empty());
    if std::env::var("CI").is_ok() {
        assert_ne!(
            commit, "unknown",
            "CI must supply GITHUB_SHA or MKPE_EVIDENCE_COMMIT"
        );
        assert!(
            commit.len() >= 7 && commit.chars().all(|c| c.is_ascii_hexdigit()),
            "commit must be hex: {commit}"
        );
        assert!(!dirty, "CI evidence MUST bind a clean tree (dirty={dirty})");
    }
}

/// Prefer the CI bind-step flag (`MKPE_EVIDENCE_DIRTY`) so later log files under
/// `$RUNNER_TEMP` cannot invalidate a previously clean binding. Locally, fall
/// back to `git status --porcelain`.
fn evidence_dirty() -> bool {
    match std::env::var("MKPE_EVIDENCE_DIRTY") {
        Ok(v) => matches!(v.to_ascii_lowercase().as_str(), "true" | "1" | "yes"),
        Err(_) => std::process::Command::new("git")
            .args(["status", "--porcelain"])
            .output()
            .ok()
            .map(|o| o.status.success() && !o.stdout.is_empty())
            .unwrap_or(false),
    }
}

/// CORE-FEAT-01 — default test binary must not enable TPM unless explicitly expected.
#[test]
fn core_feat_01_default_features_exclude_tpm() {
    #[cfg(feature = "tpm")]
    {
        if std::env::var("MKPE_EXPECT_TPM").is_err() {
            panic!(
                "CORE-FEAT-01: default features must be software-only; \
                 tpm is enabled without MKPE_EXPECT_TPM=1"
            );
        }
    }
}
