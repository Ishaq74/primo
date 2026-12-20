//! Typed security policy for external project execution.
//!
//! Authorization, requested restrictions, backend capabilities, and effective
//! guarantees are distinct. Only this module can construct ExecutionDecision.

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
    pub syscall_filter: bool,
    pub verified_backend: bool,
}

impl IsolationRequirements {
    pub const fn requires_backend(self) -> bool {
        self.network
            || self.filesystem
            || self.process_tree
            || self.resources
            || self.syscall_filter
            || self.verified_backend
    }
}

/// Evidence state for one isolation capability.
///
/// Only `Verified` satisfies a security requirement. `Available` means the
/// platform exposes a mechanism; `Activated` means setup succeeded; neither
/// proves that the requested restriction is actually enforced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CapabilityState {
    Unavailable,
    Available,
    Activated,
    Verified,
}

impl CapabilityState {
    pub const fn is_verified(self) -> bool {
        matches!(self, Self::Verified)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendCapabilities {
    network: CapabilityState,
    filesystem: CapabilityState,
    process_tree: CapabilityState,
    resources: CapabilityState,
    syscall_filter: CapabilityState,
    verified_backend: CapabilityState,
}

impl BackendCapabilities {
    /// No sandbox backend is currently available.
    pub const fn none() -> Self {
        Self {
            network: CapabilityState::Unavailable,
            filesystem: CapabilityState::Unavailable,
            process_tree: CapabilityState::Unavailable,
            resources: CapabilityState::Unavailable,
            syscall_filter: CapabilityState::Unavailable,
            verified_backend: CapabilityState::Unavailable,
        }
    }

    /// Construct a capability report from backend evidence. Authorization only
    #[cfg(test)]
    /// accepts `Verified`; weaker states remain visible for diagnostics.
    pub(crate) const fn new(
        network: CapabilityState,
        filesystem: CapabilityState,
        process_tree: CapabilityState,
        resources: CapabilityState,
        syscall_filter: CapabilityState,
        verified_backend: CapabilityState,
    ) -> Self {
        Self {
            network,
            filesystem,
            process_tree,
            resources,
            syscall_filter,
            verified_backend,
        }
    }

    pub const fn state(self, capability: Capability) -> CapabilityState {
        match capability {
            Capability::NetworkIsolation => self.network,
            Capability::FilesystemIsolation => self.filesystem,
            Capability::ProcessTreeIsolation => self.process_tree,
            Capability::ResourceLimits => self.resources,
            Capability::SyscallFilter => self.syscall_filter,
            Capability::VerifiedBackend => self.verified_backend,
        }
    }

    pub const fn satisfies(self, requirements: IsolationRequirements) -> bool {
        (!requirements.network || self.network.is_verified())
            && (!requirements.filesystem || self.filesystem.is_verified())
            && (!requirements.process_tree || self.process_tree.is_verified())
            && (!requirements.resources || self.resources.is_verified())
            && (!requirements.syscall_filter || self.syscall_filter.is_verified())
            && (!requirements.verified_backend || self.verified_backend.is_verified())
    }

    /// Used only by policy unit tests; production backends must provide evidence
    /// through the SandboxBackend contract.
    #[cfg(test)]
    fn verified(
        network: bool,
        filesystem: bool,
        process_tree: bool,
        resources: bool,
        syscall_filter: bool,
        verified_backend: bool,
    ) -> Self {
        let state = |enabled| {
            if enabled {
                CapabilityState::Verified
            } else {
                CapabilityState::Unavailable
            }
        };
        Self::new(
            state(network),
            state(filesystem),
            state(process_tree),
            state(resources),
            state(syscall_filter),
            state(verified_backend),
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectiveGuarantees {
    network: bool,
    filesystem: bool,
    process_tree: bool,
    resources: bool,
    syscall_filter: bool,
    verified_backend: bool,
}

impl EffectiveGuarantees {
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
    SyscallFilter,
    VerifiedBackend,
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NetworkIsolation => "network isolation",
            Self::FilesystemIsolation => "workspace filesystem isolation",
            Self::ProcessTreeIsolation => "process-tree isolation",
            Self::ResourceLimits => "resource limits",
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
    MissingCapabilities(Vec<Capability>),
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PermissionRequired => {
                f.write_str("external execution was not explicitly authorized")
            }
            Self::NetworkIsolationUnavailable => f.write_str(
                "network access is denied by default, but no backend can enforce network isolation",
            ),
            Self::NetworkPermissionRequired => {
                f.write_str("dependency acquisition requires explicit network permission")
            }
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
            Self::MissingCapabilities(missing) => {
                f.write_str("required sandbox capabilities are unavailable: ")?;
                for (index, capability) in missing.iter().enumerate() {
                    if index > 0 {
                        f.write_str(", ")?;
                    }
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

    pub const fn requirements(self) -> IsolationRequirements {
        match self.profile {
            SecurityProfile::Local => IsolationRequirements {
                network: matches!(self.network, NetworkPolicy::Deny),
                filesystem: false,
                process_tree: false,
                resources: false,
                syscall_filter: false,
                verified_backend: false,
            },
            SecurityProfile::Restricted => IsolationRequirements {
                network: true,
                filesystem: true,
                process_tree: true,
                resources: true,
                syscall_filter: false,
                verified_backend: false,
            },
            SecurityProfile::Strict => IsolationRequirements {
                network: true,
                filesystem: true,
                process_tree: true,
                resources: true,
                syscall_filter: true,
                verified_backend: true,
            },
        }
    }

    /// Produce the only token accepted by external execution after checking
    /// caller permission, policy invariants, and backend capabilities.
    pub fn authorize(
        self,
        operation: ExternalOperation,
        permission: ExecutionPermission,
        capabilities: &BackendCapabilities,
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
        let l = self.limits;
        if l.wall_time_seconds == 0
            || l.max_output_bytes == 0
            || l.max_processes == 0
            || l.max_memory_bytes == 0
            || l.max_disk_bytes == 0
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

        let r = self.requirements();
        let mut missing = Vec::new();
        if r.network && !capabilities.network.is_verified() {
            missing.push(Capability::NetworkIsolation);
        }
        if r.filesystem && !capabilities.filesystem.is_verified() {
            missing.push(Capability::FilesystemIsolation);
        }
        if r.process_tree && !capabilities.process_tree.is_verified() {
            missing.push(Capability::ProcessTreeIsolation);
        }
        if r.resources && !capabilities.resources.is_verified() {
            missing.push(Capability::ResourceLimits);
        }
        if r.syscall_filter && !capabilities.syscall_filter.is_verified() {
            missing.push(Capability::SyscallFilter);
        }
        if r.verified_backend && !capabilities.verified_backend.is_verified() {
            missing.push(Capability::VerifiedBackend);
        }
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
            requirements: r,
            guarantees: EffectiveGuarantees {
                network: capabilities.network.is_verified(),
                filesystem: capabilities.filesystem.is_verified(),
                process_tree: capabilities.process_tree.is_verified(),
                resources: capabilities.resources.is_verified(),
                syscall_filter: capabilities.syscall_filter.is_verified(),
                verified_backend: capabilities.verified_backend.is_verified(),
            },
        })
    }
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
    requirements: IsolationRequirements,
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
    pub const fn requirements(self) -> IsolationRequirements {
        self.requirements
    }
    pub const fn guarantees(self) -> EffectiveGuarantees {
        self.guarantees
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allow() -> ExecutionPermission {
        ExecutionPermission::Granted
    }
    fn all_caps() -> BackendCapabilities {
        BackendCapabilities::verified(true, true, true, true, true, true)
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
                    &all_caps(),
                ),
                Err(PolicyError::PermissionRequired)
            );
        }
    }

    #[test]
    fn network_is_denied_by_default_and_local_execution_fails_closed_without_backend() {
        assert_eq!(
            SecurityPolicy::default().authorize(
                ExternalOperation::CargoVerification,
                allow(),
                &BackendCapabilities::none()
            ),
            Err(PolicyError::NetworkIsolationUnavailable)
        );
    }

    #[test]
    fn local_execution_requires_explicit_permission_and_network_opt_in() {
        let decision = SecurityPolicy::default()
            .with_network_policy(NetworkPolicy::Allow)
            .authorize(
                ExternalOperation::CargoVerification,
                allow(),
                &BackendCapabilities::none(),
            )
            .unwrap();
        assert_eq!(decision.profile(), SecurityProfile::Local);
        assert_eq!(decision.network_policy(), NetworkPolicy::Allow);
        assert!(!decision.guarantees().network_isolated());
        assert!(!decision.guarantees().filesystem_isolated());
    }

    #[test]
    fn restricted_profile_fails_closed_without_all_core_capabilities() {
        assert_eq!(
            SecurityPolicy::for_profile(SecurityProfile::Restricted).authorize(
                ExternalOperation::CargoVerification,
                allow(),
                &BackendCapabilities::none()
            ),
            Err(PolicyError::MissingCapabilities(vec![
                Capability::NetworkIsolation,
                Capability::FilesystemIsolation,
                Capability::ProcessTreeIsolation,
                Capability::ResourceLimits,
            ]))
        );
    }

    #[test]
    fn strict_profile_also_requires_syscall_filter_and_verified_backend() {
        assert_eq!(
            SecurityPolicy::for_profile(SecurityProfile::Strict).authorize(
                ExternalOperation::CargoVerification,
                allow(),
                &BackendCapabilities::none()
            ),
            Err(PolicyError::MissingCapabilities(vec![
                Capability::NetworkIsolation,
                Capability::FilesystemIsolation,
                Capability::ProcessTreeIsolation,
                Capability::ResourceLimits,
                Capability::SyscallFilter,
                Capability::VerifiedBackend,
            ]))
        );
    }

    #[test]
    fn restricted_and_strict_reject_policy_relaxation() {
        let network = SecurityPolicy::for_profile(SecurityProfile::Restricted)
            .with_network_policy(NetworkPolicy::Allow)
            .authorize(ExternalOperation::CargoVerification, allow(), &all_caps());
        assert_eq!(network, Err(PolicyError::NetworkMustRemainDenied));

        let filesystem = SecurityPolicy::for_profile(SecurityProfile::Strict)
            .with_filesystem_scope(FilesystemScope::Host)
            .authorize(ExternalOperation::CargoVerification, allow(), &all_caps());
        assert_eq!(filesystem, Err(PolicyError::WorkspaceIsolationRequired));
    }

    #[test]
    fn profiles_accept_only_capabilities_they_require() {
        let restricted = SecurityPolicy::for_profile(SecurityProfile::Restricted)
            .authorize(ExternalOperation::CargoVerification, allow(), &all_caps())
            .unwrap();
        assert!(restricted.guarantees().network_isolated());
        assert!(restricted.guarantees().filesystem_isolated());

        let strict = SecurityPolicy::for_profile(SecurityProfile::Strict)
            .authorize(ExternalOperation::CargoVerification, allow(), &all_caps())
            .unwrap();
        assert!(strict.guarantees().syscall_filtered());
        assert!(strict.guarantees().backend_verified());
    }

    #[test]
    fn all_profile_permission_and_capability_combinations_are_checked() {
        for mask in 0_u8..64 {
            let caps = BackendCapabilities::verified(
                mask & 1 != 0,
                mask & 2 != 0,
                mask & 4 != 0,
                mask & 8 != 0,
                mask & 16 != 0,
                mask & 32 != 0,
            );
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
                let expected = (!requirements.network || mask & 1 != 0)
                    && (!requirements.filesystem || mask & 2 != 0)
                    && (!requirements.process_tree || mask & 4 != 0)
                    && (!requirements.resources || mask & 8 != 0)
                    && (!requirements.syscall_filter || mask & 16 != 0)
                    && (!requirements.verified_backend || mask & 32 != 0);
                let granted =
                    policy.authorize(ExternalOperation::CargoVerification, allow(), &caps);
                assert_eq!(
                    granted.is_ok(),
                    expected,
                    "profile={profile:?}, capability mask={mask}"
                );
                assert_eq!(
                    policy.authorize(
                        ExternalOperation::CargoVerification,
                        ExecutionPermission::Denied,
                        &caps,
                    ),
                    Err(PolicyError::PermissionRequired)
                );
            }
        }
    }

    #[test]
    fn dependency_acquisition_requires_explicit_network_permission_and_local_profile() {
        let denied = SecurityPolicy::default().authorize(
            ExternalOperation::DependencyAcquisition,
            ExecutionPermission::Granted,
            &BackendCapabilities::none(),
        );
        assert_eq!(denied, Err(PolicyError::NetworkPermissionRequired));

        let allowed = SecurityPolicy::default()
            .with_network_policy(NetworkPolicy::Allow)
            .authorize(
                ExternalOperation::DependencyAcquisition,
                ExecutionPermission::Granted,
                &BackendCapabilities::none(),
            );
        assert!(allowed.is_ok());

        let restricted = SecurityPolicy::for_profile(SecurityProfile::Restricted).authorize(
            ExternalOperation::DependencyAcquisition,
            ExecutionPermission::Granted,
            &BackendCapabilities::verified(true, true, true, true, true, true),
        );
        assert_eq!(
            restricted,
            Err(PolicyError::DependencyAcquisitionUnavailable)
        );
    }

    #[test]
    fn only_verified_capability_evidence_satisfies_policy() {
        let requirements = SecurityPolicy::for_profile(SecurityProfile::Restricted).requirements();
        for state in [
            CapabilityState::Unavailable,
            CapabilityState::Available,
            CapabilityState::Activated,
        ] {
            let capabilities = BackendCapabilities::new(
                state,
                CapabilityState::Verified,
                CapabilityState::Verified,
                CapabilityState::Verified,
                CapabilityState::Unavailable,
                CapabilityState::Unavailable,
            );
            assert!(!capabilities.satisfies(requirements));
            assert_eq!(
                SecurityPolicy::for_profile(SecurityProfile::Restricted).authorize(
                    ExternalOperation::CargoVerification,
                    allow(),
                    &capabilities,
                ),
                Err(PolicyError::MissingCapabilities(vec![
                    Capability::NetworkIsolation
                ]))
            );
        }
        assert!(BackendCapabilities::new(
            CapabilityState::Verified,
            CapabilityState::Verified,
            CapabilityState::Verified,
            CapabilityState::Verified,
            CapabilityState::Unavailable,
            CapabilityState::Unavailable,
        )
        .satisfies(requirements));
    }

    #[test]
    fn invalid_resource_limits_are_rejected() {
        let limits = ResourceLimits {
            wall_time_seconds: 0,
            ..ResourceLimits::default()
        };
        assert_eq!(
            SecurityPolicy::default()
                .with_network_policy(NetworkPolicy::Allow)
                .with_resource_limits(limits)
                .authorize(
                    ExternalOperation::CargoVerification,
                    allow(),
                    &BackendCapabilities::none(),
                ),
            Err(PolicyError::InvalidResourceLimits)
        );
    }
}
