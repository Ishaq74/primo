//! Capability contract for operating-system sandbox backends.
//!
//! This module deliberately contains no platform implementation. A backend
//! must report requested, available, activated, and verified capabilities
//! separately. The policy layer accepts only verified capabilities.

use crate::security::{
    Capability, IsolationRequirements, ResourceLimits, SecurityProfile,
};

/// A read-only description of the capabilities reported by a sandbox backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CapabilitySet {
    network_isolation: bool,
    filesystem_isolation: bool,
    process_tree_containment: bool,
    resource_limits: bool,
    environment_control: bool,
    privilege_reduction: bool,
    syscall_filter: bool,
    verified_backend: bool,
}

impl CapabilitySet {
    /// No operating-system sandbox capabilities are available.
    pub const fn none() -> Self {
        Self {
            network_isolation: false,
            filesystem_isolation: false,
            process_tree_containment: false,
            resource_limits: false,
            environment_control: false,
            privilege_reduction: false,
            syscall_filter: false,
            verified_backend: false,
        }
    }

    /// Guarantees implemented by Primo's controlled process environment,
    /// without claiming any operating-system sandbox capability.
    pub const fn broker_only() -> Self {
        Self {
            environment_control: true,
            ..Self::none()
        }
    }

    pub const fn has(self, capability: Capability) -> bool {
        match capability {
            Capability::NetworkIsolation => self.network_isolation,
            Capability::FilesystemIsolation => self.filesystem_isolation,
            Capability::ProcessTreeContainment => self.process_tree_containment,
            Capability::ResourceLimits => self.resource_limits,
            Capability::EnvironmentControl => self.environment_control,
            Capability::PrivilegeReduction => self.privilege_reduction,
            Capability::SyscallFilter => self.syscall_filter,
            Capability::VerifiedBackend => self.verified_backend,
        }
    }

    #[cfg(test)]
    pub(crate) const fn from_mask(mask: u16) -> Self {
        Self {
            network_isolation: mask & 1 != 0,
            filesystem_isolation: mask & 2 != 0,
            process_tree_containment: mask & 4 != 0,
            resource_limits: mask & 8 != 0,
            environment_control: mask & 16 != 0,
            privilege_reduction: mask & 32 != 0,
            syscall_filter: mask & 64 != 0,
            verified_backend: mask & 128 != 0,
        }
    }

    #[cfg(test)]
    pub(crate) fn for_requirements(requirements: IsolationRequirements) -> Self {
        Self {
            network_isolation: requirements.network_isolation(),
            filesystem_isolation: requirements.filesystem_isolation(),
            process_tree_containment: requirements.process_tree_control(),
            resource_limits: requirements.resource_limits(),
            environment_control: requirements.environment_control(),
            privilege_reduction: requirements.privilege_reduction(),
            syscall_filter: requirements.syscall_filter(),
            verified_backend: requirements.verified_backend(),
        }
    }
}

/// Requested and observed sandbox guarantees for one execution decision.
///
/// The three capability sets are deliberately separate:
/// - available: the host/backend can provide the capability;
/// - activated: the backend has prepared the capability for this execution;
/// - verified: the backend has evidence that the capability is active and
///   will be in force before untrusted project code begins.
///
/// A capability in activated but not verified is not sufficient to authorize
/// execution in a confined profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SandboxAssessment {
    backend_id: Option<&'static str>,
    requested: IsolationRequirements,
    available: CapabilitySet,
    activated: CapabilitySet,
    verified: CapabilitySet,
}

impl SandboxAssessment {
    /// Assessment used while no operating-system sandbox backend is installed.
    ///
    /// The controlled environment is a Primo broker guarantee. No OS-level
    /// filesystem, network, process, resource, privilege, or syscall guarantee
    /// is claimed.
    pub const fn broker_only(requested: IsolationRequirements) -> Self {
        let broker = CapabilitySet::broker_only();
        Self::from_backend(None, requested, broker, broker, broker)
    }

    pub const fn backend_id(self) -> Option<&'static str> {
        self.backend_id
    }

    pub const fn requested(self) -> IsolationRequirements {
        self.requested
    }

    pub const fn available(self) -> CapabilitySet {
        self.available
    }

    pub const fn activated(self) -> CapabilitySet {
        self.activated
    }

    pub const fn verified(self) -> CapabilitySet {
        self.verified
    }

    /// A capability cannot be activated unless available, or verified unless
    /// activated.
    pub const fn is_consistent(self) -> bool {
        let backend_capability_available = self.available.network_isolation
            || self.available.filesystem_isolation
            || self.available.process_tree_containment
            || self.available.resource_limits
            || self.available.privilege_reduction
            || self.available.syscall_filter
            || self.available.verified_backend;
        (!backend_capability_available || self.backend_id.is_some())
            && (!self.verified.verified_backend || self.backend_id.is_some())
            && self.verified.is_subset_of(self.activated)
            && self.activated.is_subset_of(self.available)
    }


    pub(crate) const fn from_backend(
        backend_id: Option<&'static str>,
        requested: IsolationRequirements,
        available: CapabilitySet,
        activated: CapabilitySet,
        verified: CapabilitySet,
    ) -> Self {
        Self {
            backend_id,
            requested,
            available,
            activated,
            verified,
        }
    }

    #[cfg(test)]
    pub(crate) const fn for_test(
        requested: IsolationRequirements,
        available: CapabilitySet,
        activated: CapabilitySet,
        verified: CapabilitySet,
    ) -> Self {
        Self::from_backend(
            Some("test-backend"),
            requested,
            available,
            activated,
            verified,
        )
    }
}

impl CapabilitySet {
    const fn is_subset_of(self, other: Self) -> bool {
        (!self.network_isolation || other.network_isolation)
            && (!self.filesystem_isolation || other.filesystem_isolation)
            && (!self.process_tree_containment || other.process_tree_containment)
            && (!self.resource_limits || other.resource_limits)
            && (!self.environment_control || other.environment_control)
            && (!self.privilege_reduction || other.privilege_reduction)
            && (!self.syscall_filter || other.syscall_filter)
            && (!self.verified_backend || other.verified_backend)
    }
}

/// Immutable input supplied to a backend capability probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SandboxRequest {
    profile: SecurityProfile,
    requirements: IsolationRequirements,
    limits: ResourceLimits,
}

impl SandboxRequest {
    pub const fn new(
        profile: SecurityProfile,
        requirements: IsolationRequirements,
        limits: ResourceLimits,
    ) -> Self {
        Self {
            profile,
            requirements,
            limits,
        }
    }

    pub const fn profile(self) -> SecurityProfile {
        self.profile
    }

    pub const fn requirements(self) -> IsolationRequirements {
        self.requirements
    }

    pub const fn limits(self) -> ResourceLimits {
        self.limits
    }
}

/// Internal contract implemented by platform-specific sandbox backends.
///
/// A backend must not report a capability as verified merely because the
/// operating system exposes a related API. It must verify that the exact
/// requested policy can be installed for the target process before any
/// untrusted project code executes. Runtime setup failure must prevent the
/// target command from being executed; it must never fall back to a weaker
/// profile.
pub(crate) trait SandboxBackend: Send + Sync {
    fn assess(&self, request: SandboxRequest) -> SandboxAssessment;
}

/// Explicit fail-closed backend used until a platform implementation exists.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct UnavailableSandboxBackend;

impl SandboxBackend for UnavailableSandboxBackend {
    fn assess(&self, request: SandboxRequest) -> SandboxAssessment {
        SandboxAssessment::broker_only(request.requirements())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::{NetworkPolicy, SecurityPolicy};

    #[test]
    fn broker_only_assessment_claims_only_environment_control() {
        let policy = SecurityPolicy::for_profile(SecurityProfile::Local)
            .with_network_policy(NetworkPolicy::Allow);
        let requirements = policy.requirements();
        let assessment = SandboxAssessment::broker_only(requirements);

        assert_eq!(assessment.backend_id(), None);
        assert!(assessment.is_consistent());
        assert!(assessment.verified().has(Capability::EnvironmentControl));
        assert!(!assessment.verified().has(Capability::NetworkIsolation));
        assert!(!assessment.verified().has(Capability::FilesystemIsolation));
        assert!(!assessment.verified().has(Capability::VerifiedBackend));
    }

    #[test]
    fn inconsistent_assessment_is_detectable() {
        let requirements = SecurityPolicy::for_profile(SecurityProfile::Restricted)
            .requirements();
        let available = CapabilitySet::for_requirements(requirements);
        let activated = CapabilitySet::none();
        let verified = CapabilitySet::for_requirements(requirements);
        let assessment =
            SandboxAssessment::for_test(requirements, available, activated, verified);

        assert!(!assessment.is_consistent());
    }

    struct VerifiedFakeBackend;

    impl SandboxBackend for VerifiedFakeBackend {
        fn assess(&self, request: SandboxRequest) -> SandboxAssessment {
            let verified = CapabilitySet::for_requirements(request.requirements());
            SandboxAssessment::for_test(
                request.requirements(),
                verified,
                verified,
                verified,
            )
        }
    }

    #[test]
    fn backend_assessment_records_all_four_stages() {
        let policy = SecurityPolicy::for_profile(SecurityProfile::Restricted);
        let request = SandboxRequest::new(
            SecurityProfile::Restricted,
            policy.requirements(),
            ResourceLimits::default(),
        );
        let assessment = VerifiedFakeBackend.assess(request);

        assert_eq!(assessment.backend_id(), Some("fake-verified"));
        assert_eq!(assessment.available(), assessment.activated());
        assert_eq!(assessment.activated(), assessment.verified());
        assert!(assessment.is_consistent());
    }

    #[test]
    fn os_capabilities_require_a_backend_identity() {
        let policy = SecurityPolicy::for_profile(SecurityProfile::Restricted);
        let capabilities = CapabilitySet::for_requirements(policy.requirements());
        let assessment = SandboxAssessment::from_backend(
            None,
            policy.requirements(),
            capabilities,
            capabilities,
            capabilities,
        );

        assert!(!assessment.is_consistent());
    }

    #[test]
    fn unavailable_backend_does_not_claim_os_isolation() {
        let policy = SecurityPolicy::for_profile(SecurityProfile::Restricted);
        let request = SandboxRequest::new(
            SecurityProfile::Restricted,
            policy.requirements(),
            ResourceLimits::default(),
        );
        let assessment = UnavailableSandboxBackend.assess(request);

        assert_eq!(assessment.available(), CapabilitySet::broker_only());
        assert_eq!(assessment.activated(), CapabilitySet::broker_only());
        assert_eq!(assessment.verified(), CapabilitySet::broker_only());
    }
}
