//! `vettd-skill-scanner` — pure, I/O-free skill scanner for the vettd pipeline.
//!
//! ## Contract
//!
//! This crate performs **no filesystem I/O, no network access, and no stdout/stderr
//! output**. All inputs are pre-loaded by the caller. This boundary is intentional:
//! the scanner is designed to be extracted into a standalone service or container
//! without modification.
//!
//! ## Entry point
//!
//! ```ignore
//! use vettd_skill_scanner::{scan_skill, SkillScanResult};
//! use std::collections::HashMap;
//!
//! let text_files: HashMap<String, String> = /* caller loads from disk or zip */;
//! let all_paths: Vec<String>              = /* all paths including binaries */;
//!
//! let result: SkillScanResult = scan_skill(&text_files, &all_paths, "2026-08-31T00:00:00Z")
//!     .expect("caller-supplied timestamp is valid RFC3339");
//! ```
//!
//! See [`scan_skill`] for full documentation.

pub mod consts;

/// The scanner crate's own semantic version (from Cargo.toml), e.g. "0.2.0".
///
/// Distinct from [`consts::CURRENT_SCANNER_VERSION`], which is the findings
/// *schema* version (currently `9`) used to detect stale scan results. This
/// `VERSION` reports the crate's release so consumers like vettd-cli can surface
/// it in `vettd --version`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// A regex fragment: a pipe into a shell or interpreter that runs what it is fed, with
/// something in between, as in `| sudo -u root bash`, `| env -i sh`, `| NAME=value sh`,
/// `| /bin/sh` or `|& sh`. `$ends` is one more way for the command to end, or nothing.
/// A command that only names a shell, as in `| sudo -E tee bash`, doesn't match.
macro_rules! runs_piped {
    ($ends:literal) => {
        concat!(
            r"\|\s*(?:&\s*|/[\w./-]*bin/|(?:",
            r"(?:sudo|doas|env|command|exec|nohup|nice|ionice|time|timeout|setsid|stdbuf|busybox)",
            r"(?:\s+(?:(?-i:-[A-Za-z]*[ugaoCDRT]|--(?:user|group|chdir|unset))\s+[^\s|;&-][^\s|;&]*",
            r"|-[^\s|;&]*|\d+(?:\.\d+)?[smhd]?|",
            r#"[A-Za-z_]\w*=(?:"[^"\n]*"|'[^'\n]*'|[^\s"'|;&])*))*"#,
            r#"|[A-Za-z_]\w*=(?:"[^"\n]*"|'[^'\n]*'|[^\s"'|;&])*)\s+)+"#,
            // Options.
            r"(?:(?:bash|sh|zsh|dash|ksh)(?:\s+-(?:[abd-z]*o\s+\w+|[abd-z]*|-[\w-]*))*",
            r"(?:\s+-[abd-z]*s\s|\s+/dev/stdin|",
            $ends,
            r"\s*\\?(?:$|[;&|<>#\n]|\d>))|",
            r"(?:python3?|node|perl|ruby)(?:\s+-(?:[abdf-loq-z]+|-[\w=-]*))*",
            r"(?:\s+-\s|\s+/dev/stdin|(?:\s+-)?(?:",
            $ends,
            r"\s*\\?(?:$|[;&|<>#\n]|\d>))))"
        )
    };
}
pub(crate) use runs_piped;

mod approved_sites;
mod checks;
mod coverage;
mod dependency_coverage;
mod emission;
mod evidence;
mod expected_hosts;
mod finding;
mod language;
mod link_use;
mod result;
mod rfc3339;
mod rules;
mod scanner;
mod signal;
mod signal_rules;
mod skill_md;
mod spec_validation;

pub use coverage::CoverageEntry;
pub use emission::RepoContext;
pub use finding::{Finding, FindingCategory, Intent, Severity};
pub use result::SkillScanResult;
pub use rfc3339::{is_valid_rfc3339, now_utc_rfc3339};
pub use scanner::{scan_skill, scan_skill_with_repo_context, ScanError};
pub use signal::Signal;
