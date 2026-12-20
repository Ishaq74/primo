use crate::model::{FindingKind, Severity};
use serde::Serialize;

#[derive(Debug, Clone, Copy, Serialize)]
pub struct RuleInfo {
    pub id: &'static str,
    pub analyzer: &'static str,
    pub kind: FindingKind,
    pub default_severity: Severity,
    pub summary: &'static str,
    pub guidance: &'static str,
}

const RULES: &[RuleInfo] = &[
    RuleInfo {
        id: "MD001",
        analyzer: "markdown",
        kind: FindingKind::Convention,
        default_severity: Severity::Warning,
        summary: "Heading levels must not skip levels.",
        guidance: "Increase heading levels one step at a time.",
    },
    RuleInfo {
        id: "MD018",
        analyzer: "markdown",
        kind: FindingKind::Convention,
        default_severity: Severity::Warning,
        summary: "ATX heading markers must be followed by a space.",
        guidance: "Write # Heading, not #Heading.",
    },
    RuleInfo {
        id: "MD019",
        analyzer: "markdown",
        kind: FindingKind::Convention,
        default_severity: Severity::Warning,
        summary: "ATX heading markers must be followed by exactly one space.",
        guidance: "Use one space after the heading marker.",
    },
    RuleInfo {
        id: "MD022",
        analyzer: "markdown",
        kind: FindingKind::Convention,
        default_severity: Severity::Warning,
        summary: "Headings should be surrounded by blank lines.",
        guidance: "Insert a blank line before and after each heading.",
    },
    RuleInfo {
        id: "MD031",
        analyzer: "markdown",
        kind: FindingKind::Convention,
        default_severity: Severity::Warning,
        summary: "Fenced code blocks should be surrounded by blank lines.",
        guidance: "Insert a blank line before and after the fenced code block.",
    },
    RuleInfo {
        id: "MD032",
        analyzer: "markdown",
        kind: FindingKind::Convention,
        default_severity: Severity::Warning,
        summary: "Lists should be surrounded by blank lines.",
        guidance: "Insert a blank line before and after each list.",
    },
    RuleInfo {
        id: "MD045",
        analyzer: "markdown",
        kind: FindingKind::RuleViolation,
        default_severity: Severity::Warning,
        summary: "Images should provide alternative text.",
        guidance: "Describe the image in its alt text.",
    },
    RuleInfo {
        id: "MD047",
        analyzer: "markdown",
        kind: FindingKind::Convention,
        default_severity: Severity::Warning,
        summary: "Markdown files should end with a newline.",
        guidance: "Add a final newline.",
    },
    RuleInfo {
        id: "MD051",
        analyzer: "markdown",
        kind: FindingKind::Defect,
        default_severity: Severity::Warning,
        summary: "Local link targets and Markdown heading fragments must exist.",
        guidance: "Correct the relative path or fragment.",
    },
    RuleInfo {
        id: "PRIMO_RUST_SYNTAX",
        analyzer: "primo-rust",
        kind: FindingKind::Defect,
        default_severity: Severity::Error,
        summary: "Rust source cannot be parsed.",
        guidance: "Fix the syntax error before relying on semantic compiler diagnostics.",
    },
    RuleInfo {
        id: "PRIMO_RUST_UNWRAP",
        analyzer: "primo-rust",
        kind: FindingKind::Risk,
        default_severity: Severity::Warning,
        summary: "An unwrap() call may panic.",
        guidance: "Prefer explicit error handling or propagation where appropriate.",
    },
    RuleInfo {
        id: "PRIMO_RUST_EXPECT",
        analyzer: "primo-rust",
        kind: FindingKind::Risk,
        default_severity: Severity::Warning,
        summary: "An expect() call may panic.",
        guidance: "Document the invariant and keep the panic boundary intentional.",
    },
    RuleInfo {
        id: "PRIMO_RUST_UNSAFE_API_DOC",
        analyzer: "primo-rust",
        kind: FindingKind::Risk,
        default_severity: Severity::Warning,
        summary: "A public unsafe function or method has no rustdoc documentation.",
        guidance:
            "Document the safety contract and caller obligations, including a # Safety section.",
    },
    RuleInfo {
        id: "PRIMO_RUST_UNSAFE",
        analyzer: "primo-rust",
        kind: FindingKind::Risk,
        default_severity: Severity::Warning,
        summary: "An unsafe block needs a local safety justification.",
        guidance: "Document the invariants that make the unsafe operation valid.",
    },
    RuleInfo {
        id: "PRIMO_RUST_PANIC",
        analyzer: "primo-rust",
        kind: FindingKind::Risk,
        default_severity: Severity::Warning,
        summary: "An explicit panic or unreachable path exists.",
        guidance: "Verify that panicking is appropriate at this boundary.",
    },
    RuleInfo {
        id: "clippy::todo",
        analyzer: "clippy",
        kind: FindingKind::RuleViolation,
        default_severity: Severity::Warning,
        summary: "Detect todo!() placeholders.",
        guidance: "Complete or explicitly document the placeholder.",
    },
    RuleInfo {
        id: "clippy::unimplemented",
        analyzer: "clippy",
        kind: FindingKind::RuleViolation,
        default_severity: Severity::Warning,
        summary: "Detect unimplemented!() placeholders.",
        guidance: "Implement the behavior before considering the code complete.",
    },
    RuleInfo {
        id: "clippy::dbg_macro",
        analyzer: "clippy",
        kind: FindingKind::Convention,
        default_severity: Severity::Warning,
        summary: "Detect dbg!() debugging macros.",
        guidance: "Remove temporary debugging output.",
    },
    RuleInfo {
        id: "RUSTC",
        analyzer: "cargo",
        kind: FindingKind::Defect,
        default_severity: Severity::Error,
        summary: "Rust compiler diagnostic without an upstream code.",
        guidance: "Read the compiler message and source location.",
    },
    RuleInfo {
        id: "RUSTFMT",
        analyzer: "rustfmt",
        kind: FindingKind::Convention,
        default_severity: Severity::Warning,
        summary: "Rust formatting check failed.",
        guidance: "Run cargo fmt --all and review the resulting changes.",
    },
];

pub fn rules() -> &'static [RuleInfo] {
    RULES
}

pub fn find_rule(id: &str) -> Option<&'static RuleInfo> {
    RULES.iter().find(|rule| rule.id.eq_ignore_ascii_case(id))
}
