# Primo Lint — Sandbox backend contract and platform feasibility

Status: architecture contract, not an implementation or a security certification.

This document defines the boundary between `ExecutionBroker` and future OS-specific sandbox backends. No platform backend is shipped by this change. Until a backend passes the adversarial conformance suite, `restricted` and `strict` remain unavailable and must fail closed.

## 1. Objective

The broker must never infer isolation from a platform name, a successful API call, or a requested configuration. A capability is usable only when the backend can show that the restriction was activated for the exact child process and that its enforcement was verified.

The security decision and the mechanism are separate:

- `SecurityPolicy` decides which guarantees are mandatory.
- `BackendCapabilities` reports evidence for each guarantee.
- `ExecutionBroker` checks the report again immediately before delegating process creation.
- A `SandboxBackend` owns the isolated launch. It must not call the process runner until every requested control is active and verified.
- Conformance tests establish whether a backend is allowed to report a capability as `Verified`.

The broker-side contract is intentionally platform-neutral. Platform implementations must not claim equivalence merely because they implement the same capability names.

## 2. Capability evidence states

Each capability has exactly one evidence state:

| State | Meaning | Satisfies a security requirement? |
|---|---|---:|
| `Unavailable` | The mechanism is absent, disabled, or cannot be used in this environment. | No |
| `Available` | The OS exposes a mechanism, but this execution has not enabled it. | No |
| `Activated` | Setup returned success for this execution, but effective enforcement has not yet been verified. | No |
| `Verified` | The backend has verified the restriction for the child process using the defined evidence and conformance procedure. | Yes |

The distinction is security-critical. For example, the presence of the Landlock syscall does not prove that the correct filesystem rules were installed; a Windows Job Object existing does not prove the child was assigned before it ran; and an App Sandbox entitlement in a build artifact does not prove that the launched helper inherited the intended sandbox.

A backend report is an evidence snapshot, not a promise that a later execution will have the same capabilities. The broker rechecks the report immediately before launch. The backend must still fail closed if activation or verification fails during launch.

## 3. Capability vocabulary

Capabilities are independent. A backend reports each separately:

- **Network isolation**: untrusted child and descendants cannot communicate over external or host-local network paths, including raw sockets and inherited descriptors. A Cargo offline flag is not network isolation.
- **Filesystem isolation**: child can access only explicitly granted workspace and runtime paths. Read/write permissions, symlink traversal, mount points, device nodes, procfs/sysfs, and inherited handles must be covered.
- **Process-tree containment**: descendants cannot escape tracking, limits, or teardown by re-parenting, detaching, or creating new sessions/jobs.
- **Resource limits**: enforced limits for wall time, process/task count, memory, CPU where required, and writable storage. Output capture limits alone do not satisfy this capability.
- **Syscall filtering**: a restrictive syscall policy is installed for the child and inherited descendants where the OS mechanism supports it. This is an additional strict-profile control, not a substitute for filesystem or network isolation.
- **Verified backend**: backend implementation/version/platform tuple has passed the applicable adversarial conformance suite. This is a meta-capability and cannot be self-awarded merely because setup succeeded.

Environment control and privilege reduction are mandatory backend design obligations even though they are not currently separate profile bits. Backends must clear ambient credentials and wrappers, minimize inherited handles, avoid privilege elevation, and drop unnecessary privileges. Any future profile that needs to distinguish these controls must add explicit capability states rather than silently folding them into another capability.

## 4. Launch contract

A backend implementation must follow this sequence:

1. **Probe** the current OS, kernel/runtime version, feature availability, privilege level, parent process constraints, and relevant policy configuration. Report unavailable capabilities explicitly.
2. **Validate** the requested capability set and resource limits. Reject unknown or contradictory requirements.
3. **Prepare** the complete isolation boundary before untrusted code can execute: workspace view, network policy, process containment, resource controllers, environment, handles, and privilege state.
4. **Create suspended or otherwise non-executing child state** where the platform requires it to prevent a setup race. Do not start the child and then attempt to attach controls.
5. **Activate** every requested control. Any setup error aborts launch.
6. **Verify** effective restrictions for the exact child using OS-observable evidence and backend-specific checks. A successful syscall or API return alone is insufficient.
7. Only after every requested capability is `Verified`, invoke the process runner inside the prepared boundary.
8. Track and terminate the complete process tree, collect bounded output, and release isolation resources on success, error, timeout, and cancellation.

The `SandboxBackend::execute` contract in `execution.rs` owns steps 3–8. Implementations must not call the supplied runner before all required controls are active and verified. The broker independently checks the backend's current capability report before calling the backend. A missing backend or any state below `Verified` prevents launch.

There is no fallback from `strict` to `restricted`, or from `restricted` to `local`. The user must explicitly choose a different profile in a separate request.

## 5. Profile requirements

- **local**: no OS sandbox is promised. External execution still requires explicit permission. Network use during dependency acquisition requires separate network consent. If the policy explicitly requests network denial, local execution requires a verified network-isolation capability; otherwise it is refused.
- **restricted**: requires verified network isolation, workspace-only filesystem access, process-tree containment, and resource limits. No backend currently qualifies.
- **strict**: requires every restricted capability plus verified syscall filtering and a backend that has passed the strict conformance suite. No backend currently qualifies.

The current `BackendCapabilities::none()` deliberately reports all capabilities as unavailable. Test-only constructors do not create production capabilities.

## 6. Platform feasibility assessment

This is a feasibility assessment, not a claim that the mechanisms below have been integrated or tested by Primo.

### Linux

**Candidate composition**

- User, mount, PID, IPC, UTS, and network namespaces for separated resource views. User namespaces can enable unprivileged namespace creation on supported configurations, but distributions and administrators may disable them; other namespace operations can still require privileges.
- Landlock for unprivileged filesystem access restrictions. The backend must query the supported ABI and build rules only from rights actually available. A missing or insufficient ABI is a hard refusal for any profile requiring the missing filesystem guarantees.
- Seccomp-BPF for syscall attack-surface reduction. The kernel documentation explicitly says seccomp filtering is not itself a sandbox; it must complement filesystem, network, namespace, and privilege controls.
- cgroup v2 controllers for memory, process count, CPU and I/O controls. Availability depends on kernel configuration, enabled controllers, delegated subtree permissions, and the host's cgroup manager.

**Constraints and decision**

Linux is the first implementation candidate because the mechanisms are kernel-enforced and can be composed without a privileged daemon on suitably configured systems. It is not universally available: user namespaces may be disabled, Landlock ABI/rights vary, cgroup v2 may not be delegated, and CI runners may not expose required controllers. The backend must probe actual capabilities and refuse when any mandatory control cannot be installed and verified. Do not advertise one minimum kernel version until the implementation chooses concrete Landlock rights and namespace/cgroup strategy and tests that exact matrix.

### Windows

**Candidate composition**

- AppContainer provides a low-privilege process identity with explicit filesystem/registry and network resource grants. The backend must create a private profile/SID, apply deny-by-default grants, and verify the resulting token and access policy.
- Restricted tokens can remove privileges and groups, but they do not independently provide complete filesystem/network isolation.
- Job Objects can group processes, enforce process/resource limits, account resources, and terminate contained descendants. Child processes normally inherit job membership, subject to breakaway and nested-job rules.
- To avoid a launch race, create the process suspended, assign it to the Job Object, apply and verify the required limits, then resume it. Handle assignment failures and pre-existing host job restrictions explicitly.

**Constraints and decision**

A Windows backend is technically plausible, but AppContainer ACL construction, network policy, inherited handles, nested host jobs, and process creation ordering require dedicated implementation and adversarial tests. Job Objects alone are not a sandbox and do not provide workspace-only filesystem or network denial. Windows remains unsupported for `restricted` and `strict` until the complete composition passes CI on the minimum supported Windows versions.

### macOS

**Candidate composition**

- Apple App Sandbox is a kernel-enforced access-control facility based on signed entitlements. Apple documents how a command-line helper embedded in a sandboxed app inherits the containing app's sandbox when configured with the required entitlements.
- The App Sandbox controls file and network access through entitlements and container/user-selected access. The actual helper's signed entitlements and runtime sandbox state must be verified.
- The legacy `sandbox-exec` command is deprecated and must not be used as the foundation of a new backend.

**Constraints and decision**

The standalone CLI distribution model is not yet compatible with a defensible App Sandbox claim without a defined signing, entitlement, helper inheritance, and release process. The App Sandbox may be viable when Primo is distributed as a properly signed sandboxed macOS app with an embedded helper; that is a product/distribution decision, not a portable CLI switch. Until that packaging path exists and can be tested, macOS `restricted` and `strict` are unavailable. Do not replace the missing mechanism with deprecated `sandbox-exec`.

## 7. Versioned support matrix

| Platform target | local | restricted | strict | Current decision |
|---|---:|---:|---:|---|
| Linux | Yes, with explicit execution/network permissions | Unavailable | Unavailable | First backend candidate; kernel and cgroup prerequisites must be probed |
| Windows | Yes, with explicit execution/network permissions | Unavailable | Unavailable | AppContainer + Job Object composition needs implementation and conformance |
| macOS | Yes, with explicit execution/network permissions | Unavailable | Unavailable | Requires signed App Sandbox distribution and helper inheritance |

This matrix describes the current Primo support decision, not theoretical OS capability. A platform version may be promoted only by a separate backend implementation PR with a pinned minimum OS/kernel matrix, reproducible CI coverage, and passing adversarial tests.

## 8. Backend conformance requirements

A backend cannot report `Verified` until tests demonstrate at least:

- network denied for TCP, UDP, DNS, loopback, IPv4/IPv6, raw sockets where available, and inherited socket handles;
- filesystem access denied outside the declared workspace/runtime roots, including symlinks, hardlinks, mount/reparse points, device paths, and path races;
- descendants remain in the process boundary after fork/spawn, session detachment, re-parenting, and cancellation;
- process, memory, CPU/time, disk and output limits are actually enforced;
- credentials, environment variables, inherited handles and privileges are reduced as specified;
- failed or partially applied setup never starts the child;
- cleanup occurs after normal exit, crash, timeout, cancellation, and broker failure;
- backend and OS version mismatches fail closed.

The fake backend tests in this PR validate the broker contract and state transitions only. They are not evidence of OS isolation and must never be reported as sandbox conformance.

## 9. Explicit limitations

No user-space sandbox can guarantee safety against kernel vulnerabilities, host compromise, privileged hostile host processes, hardware attacks, or flaws in the sandbox implementation itself. A backend also cannot claim that a process is safe merely because it runs in a namespace, AppContainer, Job Object, or App Sandbox. The security claim is the tested composition of controls and its stated threat assumptions.

## 10. Primary platform references

These upstream documents support the feasibility notes. They are design inputs, not proof that Primo has implemented or validated the mechanisms.

- Linux namespaces: https://man7.org/linux/man-pages/man7/namespaces.7.html
- Linux Landlock ABI and feature discovery: https://www.kernel.org/doc/html/latest/userspace-api/landlock.html
- Linux seccomp filter and its explicit non-sandbox limitation: https://docs.kernel.org/userspace-api/seccomp_filter.html
- Linux cgroup v2 controllers and process/resource limits: https://docs.kernel.org/admin-guide/cgroup-v2.html
- Windows AppContainer isolation: https://learn.microsoft.com/en-us/windows/win32/secauthz/appcontainer-isolation
- Windows Job Objects and process-tree/resource behavior: https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects
- Apple App Sandbox and entitlements: https://developer.apple.com/documentation/security/app-sandbox
- Apple sandboxed command-line helper inheritance: https://developer.apple.com/documentation/xcode/embedding-a-helper-tool-in-a-sandboxed-app
- Deprecated macOS `sandbox-exec` manual: https://www.manpagez.com/man/1/sandbox-exec/
