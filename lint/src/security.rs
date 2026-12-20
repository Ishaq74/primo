//! Typed security policy for external project execution.
//!
//! Authorization, requested restrictions, backend capability states, and
//! effective guarantees are distinct. Only this module can construct an
//! ExecutionDecision, and it accepts only a consistent assessment whose
//! required capabilities are verified.

use crate::sandbox::{CapabilitySet, SandboxAssessment};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SecurityProfile {
    #[default]
    Local,
    Restricted,
    Strict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExternalOperation {
    DependencyAcquisition,
    CargoVerification,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionPermission {
    Denied,
    Granted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkPolicy {
    Deny,
    Allow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilesystemScope {
    WorkspaceOnly,
    Host,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceLimits {
    pub wall_time_seconds: u64,
    pub max_output_bytes: usize,
    pub max_processes: u32,
    pub max_memory_bytes: u64,
    pub max_disk_bytes: u64,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            wall_time_seconds: 600,
            max_output_bytes: 4 * 1024 * 1024,
            max_processes: 64,
            max_memory_bytes: 2 * 1024 * 1024 * 1024,
            max_disk_bytes: 4 * 1024 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IsolationRequirements {
    pub network: bool,
    pub filesystem: bool,
    pub process_tree: bool,
    pub resources: bool,
    pub environment_control: bool,
    pub privilege_reduction: bool,
    pub syscall_filter: bool,
    pub verified_backend: bool,
}

impl IsolationRequirements {
    pub const fn network_isolation(self) -> bool {
        self.network
    }
    pub const fn filesystem_isolation(self) -> bool {
        self.filesystem
    }
    pub const fn process_tree_control(self) -> bool {
        self.process_tree
    }
    pub const fn resource_limits(self) -> bool {
        self.resources
    }
    pub const fn environment_control(self) -> bool {
        self.environment_control
    }
    pub const fn privilege_reduction(self) -> bool {
        self.privilege_reduction
    }
    pub const fn syscall_filter(self) -> bool {
        self.syscall_filter
    }
    pub const fn verified_backend(self) -> bool {
        self.verified_backend
    }

    pub(crate) fn required_capabilities(self) -> Vec<Capability> {
        let mut required = Vec::new();
        if self.network {
            required.push(Capability::NetworkIsolation);
        }
        if self.filesystem {
            required.push(Capability::FilesystemIsolation);
        }
        if self.process_tree {
            required.push(Capability::ProcessTreeIsolation);
        }
        if self.resources {
            required.push(Capability::ResourceLimits);
        }
        if self.environment_control {
            required.push(Capability::EnvironmentControl);
        }
        if self.privilege_reduction {
            required.push(Capability::PrivilegeReduction);
        }
        if self.syscall_filter {
            required.push(Capability::SyscallFilter);
        }
        if self.verified_backend {
            required.push(Capability::VerifiedBackend);
        }
        required
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectiveGuarantees {
    network: bool,
    filesystem: bool,
    process_tree: bool,
    resources: bool,
    environment_control: bool,
    privilege_reduction: bool,
    syscall_filter: bool,
    verified_backend: bool,
}

impl EffectiveGuarantees {
    pub(crate) const fn has(self, capability: Capability) -> bool {
        match capability {
            Capability::NetworkIsolation => self.network,
            Capability::FilesystemIsolation => self.filesystem,
            Capability::ProcessTreeIsolation => self.process_tree,
            Capability::ResourceLimits => self.resources,
            Capability::EnvironmentControl => self.environment_control,
            Capability::PrivilegeReduction => self.privilege_reduction,
            Capability::SyscallFilter => self.syscall_filter,
            Capability::VerifiedBackend => self.verified_backend,
        }
    }

    pub const fn network_isolated(self) -> bool {
        self.network
    }
    pub const fn filesystem_isolated(self) -> bool {
        self.filesystem
    }
    pub const fn process_tree_isolated(self) -> bool {
        self.process_tree
    }
    pub const fn resources_limited(self) -> bool {
        self.resources
    }
    pub const fn environment_controlled(self) -> bool {
        self.environment_control
    }
    pub const fn privileges_reduced(self) -> bool {
        self.privilege_reduction
    }
    pub const fn syscall_filtered(self) -> bool {
        self.syscall_filter
    }
    pub const fn backend_verified(self) -> bool {
        self.verified_backend
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Capability {
    NetworkIsolation,
    FilesystemIsolation,
    ProcessTreeIsolation,
    ResourceLimits,
    EnvironmentControl,
    PrivilegeReduction,
    SyscallFilter,
    VerifiedBackend,
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NetworkIsolation => "network isolation",
            Self::FilesystemIsolation => "workspace filesystem isolation",
            Self::ProcessTreeIsolation => "process-tree containment",
            Self::ResourceLimits => "resource limits",
            Self::EnvironmentControl => "controlled process environment",
            Self::PrivilegeReduction => "privilege reduction",
            Self::SyscallFilter => "syscall filtering",
            Self::VerifiedBackend => "verified sandbox backend",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    PermissionRequired,
    NetworkIsolationUnavailable,
    NetworkPermissionRequired,
    DependencyAcquisitionUnavailable,
    NetworkMustRemainDenied,
    WorkspaceIsolationRequired,
    InvalidResourceLimits,
    AssessmentMismatch,
    InconsistentAssessment,
    MissingCapabilities(Vec<Capability>),
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PermissionRequired => f.write_str("external execution was not explicitly authorized"),
            Self::NetworkIsolationUnavailable => f.write_str(
                "network access is denied by default, but no backend can enforce network isolation",
            ),
            Self::NetworkPermissionRequired => f.write_str(
                "dependency acquisition requires explicit network permission",
            ),
            Self::DependencyAcquisitionUnavailable => f.write_str(
                "dependency acquisition is not available in restricted or strict profiles yet",
            ),
            Self::NetworkMustRemainDenied => {
                f.write_str("restricted and strict profiles require network denial")
            }
            Self::WorkspaceIsolationRequired => f.write_str(
                "restricted and strict profiles require workspace-only filesystem access",
            ),
            Self::InvalidResourceLimits => {
                f.write_str("execution resource limits must all be greater than zero")
            }
            Self::AssessmentMismatch => f.write_str(
                "sandbox assessment does not match the requested security policy",
            ),
            Self::InconsistentAssessment => f.write_str(
                "sandbox assessment is inconsistent: verified capabilities must be activated and available",
            ),
            Self::MissingCapabilities(missing) => {
                f.write_str("required sandbox capabilities are not verified: ")?;
                for (index, capability) in missing.iter().enumerate() {
                    if index > 0 { f.write_str(", ")?; }
                    capability.fmt(f)?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for PolicyError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecurityPolicy {
    profile: SecurityProfile,
    network: NetworkPolicy,
    filesystem: FilesystemScope,
    limits: ResourceLimits,
}

impl Default for SecurityPolicy {
    fn default() -> Self {
        Self::for_profile(SecurityProfile::Local)
    }
}

impl SecurityPolicy {
    pub const fn for_profile(profile: SecurityProfile) -> Self {
        match profile {
            SecurityProfile::Local => Self {
                profile,
                network: NetworkPolicy::Deny,
                filesystem: FilesystemScope::Host,
                limits: ResourceLimits {
                    wall_time_seconds: 600,
                    max_output_bytes: 4 * 1024 * 1024,
                    max_processes: 64,
                    max_memory_bytes: 2 * 1024 * 1024 * 1024,
                    max_disk_bytes: 4 * 1024 * 1024 * 1024,
                },
            },
            SecurityProfile::Restricted | SecurityProfile::Strict => Self {
                profile,
                network: NetworkPolicy::Deny,
                filesystem: FilesystemScope::WorkspaceOnly,
                limits: ResourceLimits {
                    wall_time_seconds: 600,
                    max_output_bytes: 4 * 1024 * 1024,
                    max_processes: 64,
                    max_memory_bytes: 2 * 1024 * 1024 * 1024,
                    max_disk_bytes: 4 * 1024 * 1024 * 1024,
                },
            },
        }
    }

    pub const fn with_network_policy(mut self, network: NetworkPolicy) -> Self {
        self.network = network;
        self
    }
    pub const fn with_filesystem_scope(mut self, filesystem: FilesystemScope) -> Self {
        self.filesystem = filesystem;
        self
    }
    pub const fn with_resource_limits(mut self, limits: ResourceLimits) -> Self {
        self.limits = limits;
        self
    }
    pub const fn profile(self) -> SecurityProfile {
        self.profile
    }
    pub const fn network_policy(self) -> NetworkPolicy {
        self.network
    }
    pub const fn filesystem_scope(self) -> FilesystemScope {
        self.filesystem
    }
    pub const fn resource_limits(self) -> ResourceLimits {
        self.limits
    }

    /// Capabilities that must be verified before an external process can run.
    pub const fn requirements(self) -> IsolationRequirements {
        match self.profile {
            SecurityProfile::Local => IsolationRequirements {
                network: matches!(self.network, NetworkPolicy::Deny),
                filesystem: false,
                process_tree: false,
                resources: false,
                environment_control: true,
                privilege_reduction: false,
                syscall_filter: false,
                verified_backend: false,
            },
            SecurityProfile::Restricted => IsolationRequirements {
                network: true,
                filesystem: true,
                process_tree: true,
                resources: true,
                environment_control: true,
                privilege_reduction: true,
                syscall_filter: false,
                verified_backend: true,
            },
            SecurityProfile::Strict => IsolationRequirements {
                network: true,
                filesystem: true,
                process_tree: true,
                resources: true,
                environment_control: true,
                privilege_reduction: true,
                syscall_filter: true,
                verified_backend: true,
            },
        }
    }

    /// Produce the only token accepted by external execution after checking
    /// caller permission, policy invariants, and a consistent verified assessment.
    pub fn authorize(
        self,
        operation: ExternalOperation,
        permission: ExecutionPermission,
        assessment: &SandboxAssessment,
    ) -> Result<ExecutionDecision, PolicyError> {
        if permission != ExecutionPermission::Granted {
            return Err(PolicyError::PermissionRequired);
        }
        if operation == ExternalOperation::DependencyAcquisition {
            if self.profile != SecurityProfile::Local {
                return Err(PolicyError::DependencyAcquisitionUnavailable);
            }
            if self.network != NetworkPolicy::Allow {
                return Err(PolicyError::NetworkPermissionRequired);
            }
        }
        let limits = self.limits;
        if limits.wall_time_seconds == 0
            || limits.max_output_bytes == 0
            || limits.max_processes == 0
            || limits.max_memory_bytes == 0
            || limits.max_disk_bytes == 0
        {
            return Err(PolicyError::InvalidResourceLimits);
        }
        if self.profile != SecurityProfile::Local {
            if self.network != NetworkPolicy::Deny {
                return Err(PolicyError::NetworkMustRemainDenied);
            }
            if self.filesystem != FilesystemScope::WorkspaceOnly {
                return Err(PolicyError::WorkspaceIsolationRequired);
            }
        }

        let requirements = self.requirements();
        if assessment.requested() != requirements {
            return Err(PolicyError::AssessmentMismatch);
        }
        if !assessment.is_consistent() {
            return Err(PolicyError::InconsistentAssessment);
        }

        let verified = assessment.verified();
        let missing = missing_capabilities(requirements, verified);
        if !missing.is_empty() {
            if self.profile == SecurityProfile::Local
                && missing.len() == 1
                && missing[0] == Capability::NetworkIsolation
            {
                return Err(PolicyError::NetworkIsolationUnavailable);
            }
            return Err(PolicyError::MissingCapabilities(missing));
        }

        Ok(ExecutionDecision {
            operation,
            profile: self.profile,
            network: self.network,
            filesystem: self.filesystem,
            limits: self.limits,
            backend_id: assessment.backend_id(),
            guarantees: EffectiveGuarantees {
                network: verified.has(Capability::NetworkIsolation),
                filesystem: verified.has(Capability::FilesystemIsolation),
                process_tree: verified.has(Capability::ProcessTreeIsolation),
                resources: verified.has(Capability::ResourceLimits),
                environment_control: verified.has(Capability::EnvironmentControl),
                privilege_reduction: verified.has(Capability::PrivilegeReduction),
                syscall_filter: verified.has(Capability::SyscallFilter),
                verified_backend: verified.has(Capability::VerifiedBackend),
            },
        })
    }
}

fn missing_capabilities(
    requirements: IsolationRequirements,
    verified: CapabilitySet,
) -> Vec<Capability> {
    requirements
        .required_capabilities()
        .into_iter()
        .filter(|capability| !verified.has(*capability))
        .collect()
}

/// A validated execution authorization. Its private fields prevent callers
/// from fabricating a decision without passing through SecurityPolicy::authorize.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutionDecision {
    operation: ExternalOperation,
    profile: SecurityProfile,
    network: NetworkPolicy,
    filesystem: FilesystemScope,
    limits: ResourceLimits,
    backend_id: Option<&'static str>,
    guarantees: EffectiveGuarantees,
}

impl ExecutionDecision {
    pub const fn operation(self) -> ExternalOperation {
        self.operation
    }
    pub const fn profile(self) -> SecurityProfile {
        self.profile
    }
    pub const fn network_policy(self) -> NetworkPolicy {
        self.network
    }
    pub const fn filesystem_scope(self) -> FilesystemScope {
        self.filesystem
    }
    pub const fn resource_limits(self) -> ResourceLimits {
        self.limits
    }
    pub const fn backend_id(self) -> Option<&'static str> {
        self.backend_id
    }
    pub const fn guarantees(self) -> EffectiveGuarantees {
        self.guarantees
    }

    pub(crate) fn has_required_guarantees(self) -> bool {
        let policy = SecurityPolicy::for_profile(self.profile)
            .with_network_policy(self.network)
            .with_filesystem_scope(self.filesystem)
            .with_resource_limits(self.limits);
        policy
            .requirements()
            .required_capabilities()
            .into_iter()
            .all(|capability| self.guarantees.has(capability))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::CapabilitySet;

    fn allow() -> ExecutionPermission {
        ExecutionPermission::Granted
    }

    fn assessment(policy: SecurityPolicy, capabilities: CapabilitySet) -> SandboxAssessment {
        SandboxAssessment::for_test(
            policy.requirements(),
            capabilities,
            capabilities,
            capabilities,
        )
    }

    fn all_caps() -> CapabilitySet {
        CapabilitySet::from_mask(u16::MAX)
    }

    #[test]
    fn permission_is_required_even_when_backend_is_available() {
        for profile in [
            SecurityProfile::Local,
            SecurityProfile::Restricted,
            SecurityProfile::Strict,
        ] {
            let policy =
                SecurityPolicy::for_profile(profile).with_network_policy(NetworkPolicy::Allow);
            assert_eq!(
                policy.authorize(
                    ExternalOperation::CargoVerification,
                    ExecutionPermission::Denied,
                    &SandboxAssessment::broker_only(policy.requirements()),
                ),
                Err(PolicyError::PermissionRequired)
            );
        }
    }

    #[test]
    fn network_is_denied_by_default_and_local_execution_fails_closed_without_backend() {
        let policy = SecurityPolicy::default();
        assert_eq!(
            policy.authorize(
                ExternalOperation::CargoVerification,
                allow(),
                &SandboxAssessment::broker_only(policy.requirements())
            ),
            Err(PolicyError::NetworkIsolationUnavailable)
        );
    }

    #[test]
    fn local_execution_requires_explicit_permission_and_network_opt_in() {
        let policy = SecurityPolicy::default().with_network_policy(NetworkPolicy::Allow);
        let decision = policy
            .authorize(
                ExternalOperation::CargoVerification,
                allow(),
                &SandboxAssessment::broker_only(policy.requirements()),
            )
            .unwrap();
        assert_eq!(decision.profile(), SecurityProfile::Local);
        assert_eq!(decision.network_policy(), NetworkPolicy::Allow);
        assert!(!decision.guarantees().network_isolated());
        assert!(!decision.guarantees().filesystem_isolated());
        assert!(decision.guarantees().environment_controlled());
        assert!(decision.has_required_guarantees());
    }

    #[test]
    fn restricted_profile_fails_closed_without_verified_capabilities() {
        let policy = SecurityPolicy::for_profile(SecurityProfile::Restricted);
        assert_eq!(
            policy.authorize(
                ExternalOperation::CargoVerification,
                allow(),
                &SandboxAssessment::broker_only(policy.requirements())
            ),
            Err(PolicyError::MissingCapabilities(vec![
                Capability::NetworkIsolation,
                Capability::FilesystemIsolation,
                Capability::ProcessTreeIsolation,
                Capability::ResourceLimits,
                Capability::PrivilegeReduction,
                Capability::VerifiedBackend,
            ]))
        );
    }

    #[test]
    fn strict_profile_also_requires_syscall_filter() {
        let policy = SecurityPolicy::for_profile(SecurityProfile::Strict);
        assert_eq!(
            policy.authorize(
                ExternalOperation::CargoVerification,
                allow(),
                &SandboxAssessment::broker_only(policy.requirements())
            ),
            Err(PolicyError::MissingCapabilities(vec![
                Capability::NetworkIsolation,
                Capability::FilesystemIsolation,
                Capability::ProcessTreeIsolation,
                Capability::ResourceLimits,
                Capability::PrivilegeReduction,
                Capability::SyscallFilter,
                Capability::VerifiedBackend,
            ]))
        );
    }

    #[test]
    fn restricted_and_strict_reject_policy_relaxation() {
        let restricted_policy = SecurityPolicy::for_profile(SecurityProfile::Restricted);
        let network = restricted_policy
            .with_network_policy(NetworkPolicy::Allow)
            .authorize(
                ExternalOperation::CargoVerification,
                allow(),
                &assessment(restricted_policy, all_caps()),
            );
        assert_eq!(network, Err(PolicyError::NetworkMustRemainDenied));

        let strict_policy = SecurityPolicy::for_profile(SecurityProfile::Strict);
        let filesystem = strict_policy
            .with_filesystem_scope(FilesystemScope::Host)
            .authorize(
                ExternalOperation::CargoVerification,
                allow(),
                &assessment(strict_policy, all_caps()),
            );
        assert_eq!(filesystem, Err(PolicyError::WorkspaceIsolationRequired));
    }

    #[test]
    fn profiles_accept_only_capabilities_they_require() {
        let restricted_policy = SecurityPolicy::for_profile(SecurityProfile::Restricted);
        let restricted = restricted_policy
            .authorize(
                ExternalOperation::CargoVerification,
                allow(),
                &assessment(restricted_policy, all_caps()),
            )
            .unwrap();
        assert!(restricted.guarantees().network_isolated());
        assert!(restricted.guarantees().filesystem_isolated());
        assert!(restricted.guarantees().privileges_reduced());

        let strict_policy = SecurityPolicy::for_profile(SecurityProfile::Strict);
        let strict = strict_policy
            .authorize(
                ExternalOperation::CargoVerification,
                allow(),
                &assessment(strict_policy, all_caps()),
            )
            .unwrap();
        assert!(strict.guarantees().syscall_filtered());
        assert!(strict.guarantees().backend_verified());
    }

    #[test]
    fn available_capabilities_are_not_treated_as_activated_or_verified() {
        let policy = SecurityPolicy::for_profile(SecurityProfile::Restricted);
        let available = all_caps();
        let activated = CapabilitySet::broker_only();
        let verified = CapabilitySet::broker_only();
        let assessment =
            SandboxAssessment::for_test(policy.requirements(), available, activated, verified);

        assert_eq!(
            policy.authorize(ExternalOperation::CargoVerification, allow(), &assessment),
            Err(PolicyError::MissingCapabilities(vec![
                Capability::NetworkIsolation,
                Capability::FilesystemIsolation,
                Capability::ProcessTreeIsolation,
                Capability::ResourceLimits,
                Capability::PrivilegeReduction,
                Capability::VerifiedBackend,
            ]))
        );
    }

    #[test]
    fn activated_capabilities_are_not_treated_as_verified() {
        let policy = SecurityPolicy::for_profile(SecurityProfile::Restricted);
        let available = all_caps();
        let activated = all_caps();
        let verified = CapabilitySet::broker_only();
        let assessment =
            SandboxAssessment::for_test(policy.requirements(), available, activated, verified);

        assert_eq!(
            policy.authorize(ExternalOperation::CargoVerification, allow(), &assessment),
            Err(PolicyError::MissingCapabilities(vec![
                Capability::NetworkIsolation,
                Capability::FilesystemIsolation,
                Capability::ProcessTreeIsolation,
                Capability::ResourceLimits,
                Capability::PrivilegeReduction,
                Capability::VerifiedBackend,
            ]))
        );
    }

    #[test]
    fn inconsistent_assessment_is_rejected_before_authorization() {
        let policy = SecurityPolicy::for_profile(SecurityProfile::Restricted);
        let available = all_caps();
        let activated = CapabilitySet::none();
        let verified = all_caps();
        let assessment =
            SandboxAssessment::for_test(policy.requirements(), available, activated, verified);

        assert_eq!(
            policy.authorize(ExternalOperation::CargoVerification, allow(), &assessment),
            Err(PolicyError::InconsistentAssessment)
        );
    }

    #[test]
    fn assessment_must_match_the_requested_profile() {
        let policy = SecurityPolicy::for_profile(SecurityProfile::Strict);
        let other_policy = SecurityPolicy::for_profile(SecurityProfile::Restricted);
        let assessment = assessment(other_policy, all_caps());

        assert_eq!(
            policy.authorize(ExternalOperation::CargoVerification, allow(), &assessment),
            Err(PolicyError::AssessmentMismatch)
        );
    }

    #[test]
    fn all_profile_permission_and_capability_combinations_are_checked() {
        for mask in 0_u16..256 {
            let caps = CapabilitySet::from_mask(mask);
            for profile in [
                SecurityProfile::Local,
                SecurityProfile::Restricted,
                SecurityProfile::Strict,
            ] {
                let network = if profile == SecurityProfile::Local {
                    NetworkPolicy::Allow
                } else {
                    NetworkPolicy::Deny
                };
                let policy = SecurityPolicy::for_profile(profile).with_network_policy(network);
                let requirements = policy.requirements();
                let expected = requirements
                    .required_capabilities()
                    .into_iter()
                    .all(|capability| caps.has(capability));
                let assessment = SandboxAssessment::for_test(requirements, caps, caps, caps);
                let granted =
                    policy.authorize(ExternalOperation::CargoVerification, allow(), &assessment);
                assert_eq!(
                    granted.is_ok(),
                    expected,
                    "profile={profile:?}, capability mask={mask}"
                );
                assert_eq!(
                    policy.authorize(
                        ExternalOperation::CargoVerification,
                        ExecutionPermission::Denied,
                        &assessment,
                    ),
                    Err(PolicyError::PermissionRequired)
                );
            }
        }
    }

    #[test]
    fn dependency_acquisition_requires_explicit_network_permission_and_local_profile() {
        let policy = SecurityPolicy::default();
        let denied = policy.authorize(
            ExternalOperation::DependencyAcquisition,
            ExecutionPermission::Granted,
            &SandboxAssessment::broker_only(policy.requirements()),
        );
        assert_eq!(denied, Err(PolicyError::NetworkPermissionRequired));

        let allowed_policy = SecurityPolicy::default().with_network_policy(NetworkPolicy::Allow);
        let allowed = allowed_policy.authorize(
            ExternalOperation::DependencyAcquisition,
            ExecutionPermission::Granted,
            &SandboxAssessment::broker_only(allowed_policy.requirements()),
        );
        assert!(allowed.is_ok());

        let restricted = SecurityPolicy::for_profile(SecurityProfile::Restricted);
        assert_eq!(
            restricted.authorize(
                ExternalOperation::DependencyAcquisition,
                ExecutionPermission::Granted,
                &SandboxAssessment::broker_only(restricted.requirements()),
            ),
            Err(PolicyError::DependencyAcquisitionUnavailable)
        );
    }

    #[test]
    fn invalid_resource_limits_are_rejected() {
        let policy = SecurityPolicy::default()
            .with_network_policy(NetworkPolicy::Allow)
            .with_resource_limits(ResourceLimits {
                wall_time_seconds: 0,
                ..ResourceLimits::default()
            });
        assert_eq!(
            policy.authorize(
                ExternalOperation::CargoVerification,
                allow(),
                &SandboxAssessment::broker_only(policy.requirements()),
            ),
            Err(PolicyError::InvalidResourceLimits)
        );
    }
}
