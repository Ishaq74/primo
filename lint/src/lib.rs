mod custom;
mod discovery;
mod engine;
mod execution;
pub use execution::CancellationToken;
mod limits;
#[cfg(target_os = "linux")]
#[allow(dead_code)] // Probes are diagnostic only until the complete backend is enforceable.
mod linux_sandbox;
#[cfg(target_os = "linux")]
#[allow(dead_code)] // Not wired into execution until every sandbox gate is enforceable.
mod linux_sandbox_plan;
mod markdown;
mod model;
mod rules;
mod rust;
mod security;
mod workspace;

pub use engine::{LintEngine, LintRequest, Selection};
pub use model::{
    AnalyzerResult, AnalyzerStatus, Diagnostic, DiagnosticSummary, FindingKind, Fix, FixSafety,
    LintError, LintReport, ReportStatus, Severity, TextEdit,
};
pub use rules::{find_rule, rules, RuleInfo};
pub use security::{
    BackendCapabilities, Capability, CapabilityState, EffectiveGuarantees, ExecutionDecision,
    ExecutionPermission, ExternalOperation, FilesystemScope, IsolationRequirements, NetworkPolicy,
    PolicyError, ResourceLimits, SecurityPolicy, SecurityProfile,
};
