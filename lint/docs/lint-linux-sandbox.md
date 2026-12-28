# Primo Lint — Linux sandbox implementation decision

Status: implementation design; no Linux sandbox is enabled by this document.

## 1. Objective

Provide a Linux-only backend for the `restricted` profile without claiming that a namespace, a helper executable, or a successful setup call is sufficient evidence of isolation.

The backend must prepare the complete execution boundary before Cargo or any build script/proc macro starts. Missing kernel features, missing permissions, missing resource controllers, or an incomplete filesystem view must cause an explicit refusal. There is no fallback to `local`.

## 2. Candidate composition

The first candidate is a composed, rootless Linux sandbox:

| Concern | Candidate mechanism | Required evidence |
|---|---|---|
| Mount and filesystem view | Bubblewrap-created mount namespace, explicit read-only binds, isolated writable build area; evaluate Landlock as a second restriction layer | Probe and verify the exact mounts/rules; no ambient home, secrets, sockets, or project write access |
| Network | New network namespace with no external interfaces | Verify namespace identity and demonstrate denied egress from the child |
| Process tree | PID namespace with a reaper, parent-death handling, and cgroup membership | Descendant adversarial tests and complete teardown |
| Memory and process count | Delegated cgroup v2 `memory` and `pids` controllers | Write `memory.max` / `pids.max`, read them back, and test actual enforcement |
| Wall time and output | Existing broker deadline and bounded pipe readers, plus process-group/cgroup teardown | Timeout, cancellation, output-flood, and descendant tests |
| Syscall filtering | Seccomp-BPF only for a later strict profile | A separately reviewed policy and syscall-denial conformance tests |

The table is a candidate composition, not a declaration that these controls have been implemented.

### Why Bubblewrap is only a building block

Bubblewrap is a low-level namespace and mount setup tool. Its maintainers explicitly state that it is not a ready-made sandbox policy: the caller is responsible for the arguments that define the security boundary. It can construct mount, user, PID, IPC, UTS, and network namespaces, provide a PID 1 reaper, and load a seccomp filter. Those features are useful, but they do not choose safe mounts, remove secrets, define a Cargo toolchain view, or impose cgroup resource quotas for Primo.

Upstream references:
- https://github.com/containers/bubblewrap
- https://github.com/containers/bubblewrap/blob/main/README.md
- https://github.com/containers/bubblewrap/blob/main/bwrap.xml

Bubblewrap would be an explicitly documented **system runtime prerequisite**, not a Cargo crate dependency. This avoids adding a Rust wrapper crate that only forwards command-line options, but it does introduce an external executable into the trusted computing base. Before use, Primo must resolve it from a controlled system path, reject project-controlled binaries and unsafe writable locations, validate its supported version/options, and fail closed if it is absent or unsuitable. The package/version and supported distribution matrix must be pinned before enabling the backend.

Bubblewrap alone is not sufficient. In particular, its cgroup namespace option is not a resource quota. Resource limits require a writable delegated cgroup v2 subtree. The backend must create a private child cgroup, apply and read back memory/PID limits, place the sandbox launcher in it before untrusted code starts, and remove it after all descendants exit. If the host does not delegate the required controllers, the backend must refuse.

Bubblewrap's `--size BYTES --tmpfs DEST` option can cap a per-execution target or temporary filesystem. This is preferable to treating a per-file `RLIMIT_FSIZE` as an aggregate disk quota. The exact Bubblewrap version must be checked for this option, and the mounted filesystem size must be verified inside the sandbox. Upstream option reference: https://github.com/containers/bubblewrap/blob/main/bwrap.xml.

### Landlock decision

Landlock remains a candidate defense-in-depth layer, not a substitute for a correct mount namespace. Its ABI and handled rights vary by kernel. The backend must query the ABI, intersect the requested rights with those actually supported, and refuse if any mandatory filesystem right is unavailable. Enforcement for an unprivileged process requires `no_new_privs` (or a suitable capability); Primo must verify successful enforcement on the exact child before launch.

Primary reference: https://www.kernel.org/doc/html/latest/userspace-api/landlock.html

No Landlock Rust crate is proposed at this stage. The repository already has a Unix `libc` dependency, but syscall structures/constants and ABI compatibility must be reviewed before deciding whether direct syscalls are maintainable. A new dependency will be considered only if it materially reduces unsafe code without obscuring ABI/version behavior.

## 3. Filesystem layout and Cargo integration

The current Cargo runner assumes host absolute paths and a temporary Cargo home. Those paths cannot be passed through unchanged once the process runs in a private mount namespace.

The backend must construct an explicit path map:

- Project root: mounted read-only at a stable sandbox path such as `/workspace`.
- Cargo manifest: rewritten to the sandbox path; never expose the host absolute path to the child.
- Cargo home and registry cache: read-only during offline verification.
- Rustup home and selected toolchain: read-only, with only the exact required toolchain/runtime directories exposed.
- Cargo target output: a dedicated writable tmpfs with an explicit size cap. The first implementation accepts that each Cargo invocation gets a fresh target area, so `check` and `clippy` may recompile independently; preserving target caches is a later optimization and must not weaken the disk bound.
- Temporary files: a private writable tmpfs with its own explicit size cap.
- System runtime: only the required executable, dynamic linker, shared libraries, compiler/linker tools, headers, and minimal configuration files. Do not bind the entire host home or unrestricted `/etc`.
- Environment: reconstruct from the broker's allowlist and rewrite path-valued variables to their sandbox paths.
- File descriptors: close all unrelated descriptors; do not expose agent sockets, terminal descriptors, credentials, or host IPC sockets.

The source workspace remains read-only during Cargo verification. Cargo's target output and temporary data must not be placed inside the source tree. The existing per-project target directory lifecycle must be revisited: a writable host directory is not automatically a bounded filesystem. A tmpfs or quota-backed storage strategy must provide a real aggregate disk bound, and its lifecycle must preserve build outputs across the Cargo phases that share a target directory.

The backend must not infer that a path is safe from string prefix checks alone. Bind sources must be opened/validated against the intended workspace/toolchain roots, and symlink/reparse/mount behavior must be included in the filesystem threat tests.

### Offline dependency snapshot

The current broker creates a fresh temporary `CARGO_HOME` and explicitly disables Cargo networking during verification. That is a useful isolation property, but it means a restricted execution cannot assume that dependencies are already cached: the new home starts empty. A sandbox implementation must not silently re-enable network access or copy an ambient mutable Cargo cache into the sandbox.

The initial restricted contract will therefore accept only an explicit, prepared dependency snapshot (for example, a vendored source tree or a separately prepared registry cache with a verifiable manifest). The snapshot is mounted read-only. Dependency acquisition remains a separate operation and is not performed by the restricted backend. If the required locked dependencies are absent from the snapshot, Cargo verification fails with a specific “dependency snapshot incomplete” result; Primo must not fall back to online Cargo. A later design may add a separately authorized acquisition workflow, but that is not part of this backend.

This also makes the trust boundary explicit: dependency bytes are inputs to analysis, not trusted code. Build scripts and proc macros still execute only inside the same isolation boundary as the rest of Cargo verification.

## 4. Resource limits and support gates

A backend may report `ResourceLimits::Verified` only when every limit represented by the selected profile is actually enforced. `RLIMIT_FSIZE` is a per-file bound, not an aggregate disk quota; `CARGO_NET_OFFLINE` is not network isolation; a cgroup namespace is not a resource controller; and killing the direct child is not proof that descendants are gone.

The initial Linux support gate is therefore deliberately strict:

1. Bubblewrap is present, trusted, and supports every required option.
2. Required user/mount/PID/network namespaces can be created without privilege escalation.
3. The workspace and toolchain mount graph is complete and contains no unapproved host paths.
4. Network isolation is active and independently tested.
5. The required cgroup v2 controllers are delegated and writable; limits are applied and read back before launch.
6. Aggregate writable storage has an enforceable size limit.
7. Process descendants remain contained and are all terminated on timeout/cancellation.
8. The adversarial conformance suite passes on the exact kernel/distribution/runtime tuple.

Until all eight gates are met, the backend reports the corresponding capability as unavailable and `restricted` remains unavailable. `strict` additionally requires a reviewed seccomp policy and its own conformance suite.

### Read-only cgroup v2 discovery

The Linux-only `linux_sandbox` module now parses the current process's
`/proc/self/mountinfo` and `/proc/self/cgroup` entries to locate the cgroup2
mount and the process's actual cgroup directory. It reads
`cgroup.controllers` and `cgroup.subtree_control` and reports the distinction
between controllers visible to the current cgroup and controllers enabled for
its children. Mountinfo path escapes are decoded before constructing paths. The probe
also rejects non-absolute or parent-traversing mount/cgroup paths before
joining them, so malformed procfs path data cannot redirect controller reads
outside the discovered cgroup mount.

The two procfs inputs are also read with a 4 MiB + 1 byte detection
bound. Oversized `mountinfo` or `cgroup` data is rejected explicitly instead of
being accumulated without limit. This bound is defensive: normal kernel
metadata is expected to be far smaller, but the probe must not turn an
unexpectedly large procfs response into unbounded allocation.

The first limit plan is intentionally narrower than a complete resource
manager. It derives only `memory.max` from `max_memory_bytes` and `pids.max`
from `max_processes`, then compares the kernel read-back values exactly.
It rejects an unlimited (`max`) or mismatched read-back. It does not write
controls or create cgroups. Wall time and output remain supervisor duties;
aggregate disk is a bounded tmpfs/filesystem duty. The current
`ResourceLimits` type has no CPU quota, so the backend must not claim CPU
throttling or invent a fixed quota.

Read-back now requires an already-open cgroup directory descriptor. Each
control file is opened relative to that descriptor with `openat`,
`O_CLOEXEC`, and `O_NOFOLLOW`; a symlink substituted for
`memory.max` or `pids.max` is rejected. This anchors control-file lookup
to the retained directory object rather than resolving the directory path
again for every read. It does not solve secure acquisition of the directory
descriptor: the future cgroup manager must obtain that handle without
following attacker-controlled path components, retain ownership through
setup/verification/teardown, and never treat a path-only lookup as proof of
cgroup identity.

The numeric limit read-back uses the same bounded-read discipline:
`memory.max` and `pids.max` are read through a descriptor-relative
open and at most 4 MiB + 1 byte is consumed. The extra byte detects an
oversized response without allowing an unbounded allocation. A value beyond
the limit is a dedicated verification error, not a parse failure or a
truncated value that could accidentally compare equal. The current kernel
controls return short numeric values; this bound is defense in depth for
unexpected or substituted test inputs.

The acquisition primitive is now also specified in code:
`open_cgroup_directory` takes a retained filesystem-root descriptor and
resolves the mount point plus process cgroup path with Linux `openat2`,
using `RESOLVE_BENEATH`, `RESOLVE_NO_SYMLINKS`, and
`RESOLVE_NO_MAGICLINKS`. It refuses paths outside the discovered mount and
checks the opened directory's filesystem type against the cgroup v2 magic
value before returning the handle. Kernels without `openat2` support, or
filesystems that are not cgroup v2, fail closed. The caller must still supply
a trustworthy root descriptor and retain the returned handle throughout the
cgroup lifecycle. The primitive does not create child cgroups, write
controllers, or place processes.

This probe is deliberately read-only. It does **not** test whether the process
can create a child cgroup, write controller settings, or enforce a limit; file
existence and controller visibility are not evidence of delegation. In
particular, `required_controllers_enabled_for_children` is only a prerequisite signal, not
a `ResourceLimits::Verified` result. A later setup phase must create an owned
child cgroup, apply the exact requested limits, read them back, and prove
enforcement before starting untrusted code. It must also arrange placement
before exec rather than spawning Cargo and moving it afterward.

## 5. Rust concepts and implementation boundaries

The implementation will use a small number of Rust concepts deliberately:

- **Traits and trait objects:** `SandboxBackend` is the platform boundary selected by `ExecutionBroker`. The broker depends on the contract, not on Bubblewrap or Linux syscall details. The concrete Linux implementation remains private to the crate.
- **Ownership and RAII:** open directory descriptors, cgroup directories, temporary storage, and child-process handles must have explicit owners. A guard type should clean up these resources on normal return and error paths. Cleanup failure must be surfaced rather than silently treated as success.
- **Borrowing:** a prepared execution plan borrows immutable request data while the broker owns the plan and the child lifecycle. No reference to mutable repository state should outlive the preparation phase.
- **Error types:** setup errors must distinguish unsupported kernel capability, permission/delegation failure, invalid workspace input, resource setup failure, child spawn failure, cancellation, timeout, and cleanup failure. These distinctions are needed for accurate reports and tests.
- **Unsafe FFI:** direct Linux syscalls, if needed, stay in the smallest Linux-only module. Every unsafe block documents the syscall contract, pointer/descriptor validity, ownership, and failure cleanup. Safe wrappers are preferred where they preserve the exact kernel behavior we need.

### Intended file boundaries

| File | Responsibility |
|---|---|
| `src/execution.rs` | Generic broker contract and platform-neutral process lifecycle; no Linux syscall policy |
| `src/linux_sandbox.rs` | Linux backend, Bubblewrap command plan, cgroup v2 lifecycle, runtime capability probes |
| `src/workspace.rs` (coordinated with #20) | Root-relative workspace handles and no-follow validation; do not duplicate this logic in the backend |
| `tests/linux_sandbox.rs` | Linux-only adversarial integration tests; skip only with an explicit unsupported-host reason |
| `docs/lint-linux-sandbox.md` | Supported kernel/runtime matrix, guarantees, limits, and operator requirements |

No file is created merely to mirror a type. The workspace module is shared with the separate filesystem-hardening work and will be added only with that implementation. The Linux backend must not grow a second path-security implementation.

The platform backend will implement the existing internal `SandboxBackend` trait. It must own setup, launch, wait, cancellation, teardown, and error mapping. The generic `ProcessRunner` must not launch Cargo outside the boundary.

Unsafe code should be isolated to the smallest Linux-specific module and each unsafe block must explain:
- the kernel API and ABI being called;
- pointer, descriptor, and buffer validity requirements;
- ownership and cleanup of file descriptors and temporary kernel objects;
- why the call occurs before untrusted code can execute;
- how errors cause fail-closed teardown.

The generic policy module remains platform-neutral. It must not infer Linux capabilities from `cfg(target_os = "linux")`; runtime probes and per-execution verification determine the report.

### Execution interface prerequisite

The execution contract now passes an immutable `ExecutionLaunchIntent` to `SandboxBackend::execute`, alongside the validated `ExecutionDecision`. The intent exposes the operation, Cargo program kind, argument vector, canonical manifest path, environment policy, timeout, output bound, and cancellation token. The broker validates operation consistency, absolute manifest path, non-empty arguments, positive timeout/output bound, and cancellation before dispatch. This is a typed description of the requested launch, not yet a host-resolved command: the backend must still resolve trusted executables, prepare the environment allowlist, map every host path into the sandbox, and construct the final launcher command. The generic `ProcessRunner` is deliberately not supplied to the backend and cannot be used as a host-execution fallback.

The remaining execution contract work before implementing `linux_sandbox.rs` is:
- resolve the immutable intent into a fully prepared launch specification with trusted executable, exact environment, cwd, target/temp paths, and host-to-sandbox path mappings;
- the backend receives the validated `ExecutionDecision`, including the exact `ResourceLimits`, network policy, filesystem scope, and isolation requirements selected by the caller; it must not replace configured limits with hard-coded values;
- the backend can construct the complete sandbox launch specification, including host-to-sandbox path mapping and the trusted launcher;
- process supervision supports the backend's pre-exec requirements (notably cgroup placement before untrusted code can run), bounded output, cancellation, timeout, and complete descendant teardown;
- the broker cannot accidentally fall back to invoking the host Cargo executable for a request that requires isolation.

This is an architectural prerequisite, not a convenience API. Do not work around it by adding a `bwrap` prefix to Cargo arguments or by calling the current runner after namespace setup. Keep the existing fail-closed behavior until the contract and its tests prove the full launch path is inside the boundary.
## 6. Required tests

### Unit tests

- Deterministic command and mount-plan construction from a typed request.
- Host-to-sandbox path rewriting, including nested Cargo projects; `MountPlan::map_path` canonicalizes each existing path and rejects anything outside declared mount sources.
- Rejection of paths outside approved roots, symlinks, project-provided executables, unsafe helper paths, and unsupported helper versions.
- Cgroup controller discovery, limit write/read-back, and cleanup error handling.
- Capability-state transitions: unavailable → available → activated → verified only after the corresponding evidence exists.

### Linux integration tests

- The sandbox can read only the declared workspace/toolchain/runtime inputs.
- Writes to the source workspace fail; writes to the dedicated target/temp area succeed within the configured aggregate bound.
- TCP, UDP, DNS, IPv4/IPv6, loopback, and inherited network descriptors cannot reach the host/network.
- A child process cannot see or signal host processes and cannot escape teardown by forking, re-parenting, detaching, or creating a new session.
- Memory and PID limits are enforced by cgroup v2; wall-time and output by the supervisor; aggregate disk by the bounded writable filesystem. No CPU quota is currently represented by `ResourceLimits`.
- A deliberately malicious build script cannot read a host sentinel outside the allowlist, modify the source workspace, or communicate over the network.
- Any setup failure before the exec barrier proves that the untrusted payload never started.
- Timeout, cancellation, normal exit, child crash, and broker failure all clean up the complete process tree and cgroup.
- Concurrent host edits are not overwritten by sandbox setup or teardown.

Integration tests must distinguish “host does not support this prerequisite” from “backend violated the security property”. Unsupported hosts must produce a clear skip/refusal reason; they must never count as a passing conformance environment.

## 7. Validation and rollout

- Run formatting, tests, Clippy, MSRV, and license audit on the full configured matrix.
- Run the adversarial suite on a Linux runner with the required namespace and delegated cgroup v2 capabilities. A generic hosted runner is not assumed to expose these capabilities.
- Record kernel release, Landlock ABI, cgroup controller availability, Bubblewrap version, and relevant privilege/delegation state in test artifacts.
- Keep `restricted` and `strict` unavailable in every build until the conformance environment and exact supported tuple are reproducible.
- Enable only the capability set actually demonstrated by the tests. Do not enable `strict` as a side effect of implementing `restricted`.

## 8. Explicit non-goals

This backend is not a VM and does not defend against kernel vulnerabilities, host compromise, privileged hostile host processes, hardware attacks, or defects in Bubblewrap or the kernel. Its guarantees apply only to the documented and tested Linux configurations.


### Observation des permissions d'ouverture cgroup

Le helper `probe_cgroup_write_access` complète le diagnostic sans écrire
dans les pseudo-fichiers cgroup. À partir du descripteur du répertoire déjà
vérifié, il tente d'ouvrir `cgroup.subtree_control` et `cgroup.procs` en
`O_WRONLY | O_CLOEXEC | O_NOFOLLOW`, puis ferme immédiatement les handles.
Un refus de permission est rapporté comme une capacité d'ouverture absente ;
les autres erreurs sont conservées comme erreurs de diagnostic.

Cette observation est volontairement limitée : pouvoir ouvrir ces deux
contrôles ne prouve ni le droit de créer un sous-répertoire, ni le respect de
la règle « no internal processes », ni la possibilité d'activer chaque
contrôleur, ni la réussite de l'écriture d'un quota. Aucun octet n'est écrit
et aucun processus n'est déplacé. La création d'un cgroup dédié et la
vérification effective des limites restent à implémenter derrière une
barrière de lancement sûre.


### Création contrôlée d'un sous-cgroup

Le helper `CgroupChildName` accepte uniquement un composant ASCII unique (alphanumérique, point, tiret ou underscore), limité à 255 octets ; les séparateurs, chemins absolus, composants `.`/`..` et noms vides sont refusés avant tout appel système.

`create_cgroup_child` vérifie d'abord avec `fstatfs` que le descripteur parent est sur cgroup v2, avant toute mutation. Il crée ensuite le répertoire relatif au descripteur parent conservé avec `mkdirat`, puis l'ouvre avec `openat`, `O_DIRECTORY` et `O_NOFOLLOW`. Le descripteur enfant est lui aussi vérifié avec `fstatfs` pour détecter un éventuel point de montage substitué. Un nom déjà présent n'est jamais réutilisé ni écrasé. Si l'ouverture ou la vérification échoue après création, l'erreur indique que le répertoire peut rester à nettoyer ; aucune suppression par nom n'est tentée après une ouverture échouée, afin de ne pas risquer de supprimer un objet substitué concurremment.

Cette primitive est le premier pas mutateur du cycle de vie cgroup, mais elle ne constitue pas encore un gestionnaire. L'appelant doit avoir établi la délégation du parent et gérer explicitement la contrainte no-internal-process avant toute activation de contrôleur. Aucun contrôleur n'est activé, aucun quota n'est écrit, aucun PID n'est déplacé et aucun processus n'est lancé. Le descripteur du sous-cgroup retourné doit être conservé jusqu'à la vérification et au nettoyage. Les tests unitaires vérifient le nommage, le refus d'un parent sur système de fichiers ordinaire avant création, et le refus d'un nom déjà existant ; ils ne remplacent pas un test sur un vrai cgroup v2 délégué. `remove_empty_cgroup_child` complète maintenant la primitive de création : il rouvre le nom depuis le parent retenu sans suivre de lien, compare l'identité device/inode, exige un cgroup `domain` vide sans sous-cgroups ni contrôleurs activés, puis utilise `unlinkat(AT_REMOVEDIR)`. Le caller doit contrôler exclusivement le parent pendant cette opération ; la vérification finale du noyau reste nécessaire contre une arrivée concurrente de processus.


### Application des limites cgroup

`CgroupLimitPlan::apply_and_verify` est maintenant le pendant mutateur de la vérification en lecture seule. Il vérifie d'abord avec `fstatfs` que le descripteur désigne bien cgroup v2, puis écrit les valeurs exactes de `memory.max` et `pids.max` depuis le plan dérivé de `ResourceLimits`, et relit les deux contrôles pour comparer les valeurs réellement exposées par le noyau.

Chaque contrôle est ouvert relativement au descripteur du cgroup avec `O_WRONLY | O_CLOEXEC | O_NOFOLLOW`. La commande est envoyée en un seul appel `write` (avec nouvelle tentative uniquement sur `EINTR`) ; une écriture partielle est traitée comme un échec plutôt que de découper une commande cgroup en plusieurs écritures. Une erreur après la première limite peut donc laisser une configuration partielle dans le cgroup vide : l'appelant doit conserver le handle et empêcher tout lancement, puis traiter l'échec et le nettoyage.

Le helper n'active pas les contrôleurs du parent et ne déplace aucun processus. Il suppose un sous-cgroup vide déjà créé, avec `memory` et `pids` disponibles dans sa hiérarchie. Le test unitaire vérifie le refus d'un répertoire ordinaire avant toute écriture ; la réussite réelle de l'application et du read-back doit encore être couverte sur un cgroup v2 délégué.


### Préconditions d'activation des contrôleurs cgroup

Le helper probe_cgroup_controller_readiness ajoute un diagnostic en lecture seule du cgroup parent, depuis son descripteur déjà ouvert et vérifié. Il lit cgroup.type, cgroup.procs, cgroup.controllers et cgroup.subtree_control avec des ouvertures relatives openat et O_NOFOLLOW.

L'état n'est considéré comme pré-éligible à l'activation des contrôleurs de domaine que si le type est exactement "domain", si aucun PID n'est présent dans cgroup.procs, et si les contrôleurs "memory" et "pids" sont disponibles. Les états "threaded" et "domain threaded" ne satisfont pas cette condition. Le parseur refuse aussi les types inconnus et les lignes PID invalides. Il distingue les contrôleurs disponibles de ceux déjà activés pour les enfants.

Ce résultat est une observation ponctuelle, pas un verrou ni une réservation : un autre processus peut rejoindre le cgroup ou modifier son état après le probe. Le noyau reste l'autorité finale et doit valider la règle no-internal-process au moment de l'écriture dans cgroup.subtree_control. Cette étape n'effectue aucune activation, ne déplace aucun processus et ne lance aucun enfant. Il reste à concevoir un superviseur/barrière qui puisse libérer le parent sans laisser démarrer de charge non fiable avant le placement et la vérification des quotas.


### Activation contrôlée des contrôleurs cgroup

Le helper enable_required_cgroup_controllers complète le probe : il relit d'abord l'état du parent, refuse l'activation si le type n'est pas exactement "domain", si des processus sont présents ou si memory/pids ne sont pas disponibles, puis écrit uniquement les contrôleurs manquants dans cgroup.subtree_control. Chaque commande (+memory ou +pids) est envoyée par un seul appel write, avec nouvelle tentative uniquement sur EINTR. Le helper relit ensuite l'état et exige que les deux contrôleurs soient effectivement activés pour les enfants.

Le noyau revalide la contrainte no-internal-process au moment de chaque écriture. Le probe préalable n'élimine donc pas les courses ; une écriture peut échouer si l'état change entre la lecture et l'écriture.

Le helper conserve séparément les contrôleurs déjà activés avant son appel et ceux qu'il active lui-même. Si une activation ultérieure ou la vérification finale échoue, il tente de désactiver uniquement les contrôleurs activés par cet appel, dans l'ordre inverse. Il relit ensuite cgroup.subtree_control pour vérifier leur retrait. Un échec de désactivation ou de vérification est ajouté à l'erreur initiale ; il ne masque jamais la cause première. Le rollback n'est pas garanti par le noyau : par exemple, une modification concurrente ou un enfant utilisant déjà le contrôleur peut empêcher sa désactivation. Dans ce cas, l'appelant doit considérer le parent comme partiellement configuré, ne pas lancer de charge non fiable et ne pas supposer que l'état initial a été restauré. L'erreur de rollback conserve la liste des contrôleurs dont l'état est encore actif ou devenu inconnu ; residual_lease() permet de récupérer une lease de nettoyage. Tant que cette lease résiduelle n'a pas été libérée et vérifiée, le superviseur ne doit pas être déplacé vers le parent, car celui-ci peut toujours distribuer des ressources à ses enfants.

En cas de succès, la fonction retourne désormais un CgroupControllerLease. Cette lease ne possède que les contrôleurs nouvellement activés par cet appel ; ceux déjà actifs avant l'appel ne lui appartiennent pas. Sa méthode release(parent) est explicite et faillible : elle relit d'abord l'état, désactive en ordre inverse uniquement les contrôleurs encore actifs dont la lease est propriétaire, puis relit cgroup.subtree_control pour confirmer leur retrait. Elle rapporte toutes les erreurs de désactivation et de vérification. La lease est empruntée mutablement et ne vide sa liste de propriété qu'après une libération vérifiée ; en cas d'échec, l'appelant conserve donc l'objet et peut retenter le nettoyage. Il n'y a pas de nettoyage implicite dans Drop, car une opération d'E/S faillible ne pourrait pas y être signalée correctement.

Attention au cas où memory/pids étaient déjà activés avant l'appel : la lease est alors vide et ne les désactivera jamais, puisqu'ils ne lui appartiennent pas. Un orchestrateur qui prévoit de replacer ensuite le superviseur directement dans le parent doit donc refuser ce cas tant qu'il ne possède pas une stratégie de gestion persistante. Sur un cgroup non-root, le parent ne peut pas contenir de processus tout en distribuant des ressources à ses enfants ; il faut soit conserver le superviseur dans un cgroup de gestion feuille, soit disposer d'un autre emplacement valide. La simple libération d'une lease vide ne rend pas le parent apte à recevoir le superviseur. Le cycle de vie doit donc vider puis supprimer le cgroup d'exécution avant de libérer la lease. Le noyau impose une contrainte top-down : un contrôleur ne peut pas être désactivé dans un parent si un de ses enfants l'a encore activé. Les enfants de gestion et d'exécution doivent donc garder leur propre cgroup.subtree_control vide. La présence d'un processus dans le cgroup de gestion n'empêche pas, à elle seule, de désactiver les contrôleurs du parent ; la règle no-internal-process s'applique à l'activation des contrôleurs de domaine, pas à leur désactivation. Le parent doit rester sous contrôle exclusif de l'appelant pendant toute la durée de la lease, faute de quoi l'attribution de propriété des contrôleurs n'est plus fiable.

Ce helper ne déplace pas le superviseur hors du parent et ne rend donc pas activable un cgroup parent qui contient encore le processus courant ou d'autres processus. Il suppose que l'appelant lui fournit un parent délégué, vide, et déjà préparé par l'architecture du superviseur. La barrière de lancement et le placement du processus enfant avant exec ne sont toujours pas implémentés. Aucun profil restricted/strict ne doit être activé sur cette seule base.


Le test unitaire associé confirme qu'un répertoire ordinaire est refusé avant toute écriture et que le fichier témoin cgroup.subtree_control reste inchangé. Il ne simule pas le comportement du noyau cgroup v2 : un test positif d'activation et de read-back nécessite toujours un véritable sous-arbre cgroup v2 délégué.


### Placement vérifié du lanceur avant exec

Le helper move_process_to_cgroup écrit le PID du lanceur dans cgroup.procs avec une commande unique, puis relit la liste des membres et exige que le PID y figure. Le PID zéro, un système de fichiers autre que cgroup v2, une écriture partielle ou une absence au read-back provoquent un refus. Le helper ne démarre pas le processus et ne libère aucune barrière.

Le protocole prévu avec Bubblewrap utilise --block-fd 0 et un stdin relié à un pipe conservé ouvert par le parent. Dans le code Bubblewrap consulté, la lecture de ce descripteur intervient après la configuration des namespaces et l'abandon des privilèges, mais avant le fork du PID 1 et l'exec de la commande. Le parent peut donc lancer Bubblewrap, conserver la barrière fermée, placer le PID retourné par spawn dans le cgroup, vérifier cgroup.procs, puis seulement écrire l'octet qui libère Bubblewrap. --sync-fd n'offre pas cette propriété : il conserve un descripteur ouvert pendant la durée du sandbox, sans bloquer le démarrage.

Précondition impérative : l'appelant doit avoir effectivement lancé un Bubblewrap de confiance avec --block-fd 0, garder le pipe ouvert et ne jamais libérer la barrière avant la réussite du placement et du read-back. Le helper ne peut pas prouver que le processus fourni est réellement bloqué ; son contrat reste donc explicite et doit être encapsulé par le futur lanceur. Si le placement réussit mais que le read-back ou la suite échoue, le processus ne doit pas être libéré et doit être terminé. La validation réelle du protocole nécessite un test d'intégration Linux avec Bubblewrap et un cgroup v2 délégué.


### Arrêt du sous-arbre cgroup

Le helper kill_cgroup_processes_and_wait vérifie d'abord le type cgroup v2, écrit la commande "1" dans cgroup.kill en un seul appel write, puis interroge cgroup.events jusqu'à obtenir populated 0 ou atteindre le délai fourni. Le parseur exige exactement un champ populated avec une valeur 0 ou 1. Les ouvertures sont relatives au descripteur conservé et refusent les liens symboliques.

Si cgroup.kill est absent, le helper retourne explicitement Unsupported : il ne prétend pas avoir arrêté l'arbre et n'utilise pas encore de repli par énumération des PID. Si l'écriture réussit mais que la lecture d'état échoue ou expire, l'appelant doit considérer le nettoyage comme non confirmé et ne pas supprimer le cgroup ni annoncer une exécution terminée proprement. Le helper ne supprime pas le répertoire cgroup.
Les tests vérifient le parseur de populated et le refus d'un système de fichiers ordinaire sans écriture. Le comportement positif nécessite encore un cgroup v2 délégué contenant un processus de test ; il faut aussi ajouter le repli sûr pour les noyaux sans cgroup.kill avant de prétendre couvrir toutes les configurations Linux.


Durcissement complémentaire : les sous-cgroups créés par create_cgroup_child demandent le mode 0700 à mkdirat, afin de limiter l'accès au répertoire aux permissions du propriétaire. Cette restriction réduit l'exposition locale des contrôles, sans prétendre isoler le cgroup d'autres processus exécutés sous le même UID.

La création exige aussi que l'appelant contrôle exclusivement le répertoire parent. Après mkdirat, si l'ouverture du nouvel enfant ou sa vérification par fstatfs échoue, le helper tente immédiatement un unlinkat(AT_REMOVEDIR). Il ne supprime jamais récursivement un contenu : si le répertoire n'est plus vide, le nettoyage échoue et l'erreur retournée conserve l'échec initial ainsi que l'échec du rollback. ENOENT est traité comme un enfant déjà disparu. Deux tests couvrent le retrait d'un enfant vide et la préservation d'un enfant devenu non vide. Ils testent le mécanisme de rollback sur un système de fichiers ordinaire, pas la création réelle d'un cgroup v2.


### Séparation du superviseur et du parent délégué

Le helper move_current_process_to_management_cgroup déplace le processus Primo courant dans un sous-cgroup de gestion. Avant toute mutation, il lit cgroup.procs dans le parent et exige que celui-ci contienne exactement le PID courant ; il exige également que le sous-cgroup de gestion soit vide. Il réutilise ensuite move_process_to_cgroup pour déplacer Primo et vérifier sa présence dans le sous-cgroup cible, puis relit le parent pour confirmer qu'il est vide. Si cette dernière vérification échoue, il tente de replacer Primo dans le parent et conserve dans l'erreur les échecs éventuels du rollback. Le helper ne déplace jamais un autre processus.

Séquence attendue : ouvrir et conserver le handle du parent délégué ; créer un sous-cgroup de gestion ; déplacer le processus Primo courant dans ce sous-cgroup avec move_current_process_to_management_cgroup ; activer memory/pids sur le parent désormais vide ; créer ensuite le sous-cgroup d'exécution. Le superviseur reste dans le sous-cgroup de gestion, tandis que Bubblewrap et son arbre sont placés dans le sous-cgroup d'exécution.

Le premier garde-fou de cette orchestration est `validate_cgroup_management_parent`. Il formalise le préflight avant création du sous-cgroup de gestion : le parent doit être de type `domain`, contenir exactement le processus superviseur courant, ne distribuer encore aucun contrôleur à ses enfants, et exposer `memory` ainsi que `pids`. Le refus des contrôleurs déjà activés est volontaire : la première version ne peut pas prouver qu'elle en possède la propriété et ne doit donc pas désactiver un état préexistant lors du nettoyage. Le résultat reste une observation ponctuelle ; l'exclusivité du parent doit être garantie par l'appelant pendant tout le cycle de vie. Le test unitaire couvre les cas parent non exclusif, contrôleurs préactivés, contrôleur manquant et cgroup non `domain`.

`CgroupManagementGuard` matérialise maintenant cette première partie du cycle de vie. Sa construction valide le parent, conserve une copie du handle parent et crée le sous-cgroup de gestion vide. `move_supervisor_to_management` met à jour son état seulement après le déplacement vérifié ; en cas d'erreur, l'état devient `Unknown` jusqu'à ce que `reconcile()` relise `cgroup.procs` dans les deux cgroups. La réconciliation accepte uniquement une appartenance exclusive du PID superviseur à l'un des deux emplacements ; PID absent des deux ou présent dans les deux donne une erreur explicite plutôt qu'une supposition.

Le nettoyage est une opération explicite et réessayable via `restore_supervisor_and_remove(&mut self)`. Il commence par réconcilier l'emplacement, exige que le parent ne distribue plus aucun contrôleur, vérifie que le parent est vide avant d'y replacer le superviseur, confirme ensuite son retour, puis appelle `remove_empty_cgroup_child`. Si le retrait échoue après le retour du superviseur, l'état conservé est `Parent` et l'appel suivant retente uniquement le retrait. Le garde ne fait aucun I/O dans `Drop` et ne possède pas encore la lease des contrôleurs : l'orchestrateur doit terminer et supprimer le cgroup d'exécution, puis libérer et vérifier la lease avant d'appeler le nettoyage du garde. Le handle reste possédé jusqu'à la destruction normale de l'objet, même après retrait du nom cgroup. Avant le retrait, le garde compare aussi le device/inode du handle de gestion conservé avec l'entrée nommée dans le parent ; l'exigence de contrôle exclusif du parent couvre la séquence entre cette vérification et `unlinkat`.

Cette stratégie ne fonctionne que si le parent est réellement délégué, si Primo peut créer le sous-cgroup et déplacer son propre processus, et si le parent ne contient aucun autre processus. La prélecture et le read-back sont des vérifications ponctuelles : le caller doit contrôler exclusivement le parent pour éviter qu'un processus concurrent ne rejoigne celui-ci entre les opérations. Si le rollback de placement échoue, l'erreur le signale explicitement et l'appelant doit conserver les handles et ne pas activer les contrôleurs tant que l'emplacement du superviseur n'est pas rétabli et vérifié.


Deux contraintes d'intégration restent explicites : le backend devra vérifier que la version de Bubblewrap installée accepte réellement --block-fd et refuser le lancement sinon ; aucun fallback vers --sync-fd n'est sûr. En outre, pids.max et memory.max comptent les processus et la mémoire de l'ensemble du cgroup, y compris le lanceur Bubblewrap et son PID 1/reaper. Les plafonds actuels s'appliquent donc à l'arbre complet et réduisent d'autant la marge disponible pour le processus Cargo lui-même ; ils ne doivent pas être augmentés silencieusement pour compenser cette surcharge.


Attention au cycle de vie du pipe : une fermeture de l'extrémité parent produit EOF et libère également la lecture de Bubblewrap. Sur tout échec de placement/read-back, le parent doit donc terminer le processus Bubblewrap avant de fermer son handle d'écriture ; il ne suffit pas de retourner une erreur puis de laisser le handle se détruire. Avec --block-fd 0, Bubblewrap ferme stdin après avoir consommé l'octet : l'entrée standard du payload sera donc fermée. C'est acceptable pour les opérations Cargo non interactives ; si une entrée standard est un jour requise, il faudra un descripteur de barrière distinct et une transmission de FD explicitement maîtrisée.


### Lanceur Bubblewrap avec barrière encapsulée

spawn_blocked_bubblewrap prend le chemin absolu d'un binaire Bubblewrap de confiance et ses arguments, insère lui-même --block-fd 0 avant tous les arguments, et refuse toute tentative de fournir cette option depuis l'appelant. Il place --block-fd 0 avant tous les arguments appelants, crée stdin sous forme de pipe, démarre Bubblewrap, place le PID retourné par spawn dans le cgroup et vérifie cgroup.procs. Ce n'est qu'après ce read-back qu'il écrit l'unique octet de libération.

Sur tout échec de placement, le lanceur est tué puis attendu alors que le pipe est encore détenu ; le pipe n'est fermé qu'ensuite, ce qui évite qu'un EOF ne libère par accident la barrière. Si l'écriture de l'octet échoue, le même arrêt/attente est effectué. En cas de succès, stdin est fermé après l'envoi de l'octet et le Child est rendu à l'appelant pour la supervision ultérieure du sous-arbre cgroup.

Cette fonction ne résout pas elle-même la confiance dans le binaire : le chemin doit désigner une installation Bubblewrap vérifiée par le futur backend, avec une version qui prend en charge --block-fd. Le simple caractère absolu du chemin ne prouve ni l'identité ni l'intégrité de l'exécutable. Les arguments de montage, namespaces, environnement et commande restent à construire exclusivement par le backend. Le test utilise un petit exécutable simulé qui attend sur stdin et confirme que l'échec du placement ne libère pas la charge ; il ne remplace pas un test réel avec Bubblewrap et un cgroup v2 délégué.


Précondition de nettoyage renforcée : avant même de démarrer Bubblewrap, spawn_blocked_bubblewrap vérifie que le descripteur cible est bien sur cgroup v2 et que cgroup.kill peut être ouvert en écriture sans suivre de lien symbolique. Si le contrôle est absent ou inaccessible, le lancement est refusé avant spawn. Cela évite de démarrer une charge dont le backend ne pourrait pas garantir le mécanisme de terminaison de l'arbre. Cette vérification reste un préflight : les permissions et l'état du cgroup peuvent changer ensuite, donc l'appelant doit encore traiter tout échec réel de kill comme un nettoyage non confirmé.


Correction de construction des arguments : --block-fd 0 est désormais placé au tout début de la ligne de commande Bubblewrap, avant tous les arguments fournis par le backend. Cela fonctionne aussi lorsque la commande Bubblewrap ne contient pas de séparateur explicite -- ; l'option ne risque donc pas d'être interprétée comme un argument de la commande invitée.


Le processus Bubblewrap lui-même est maintenant lancé avec un environnement hôte vidé (env_clear), un répertoire courant fixé à "/" et stdout/stderr capturés dans des pipes. Aucun PATH, HOME, token ou variable arbitraire du processus Primo n'est hérité par le lanceur. L'environnement destiné à Cargo doit être construit explicitement dans la configuration Bubblewrap via les options de l'environnement invité, et les sorties sont maintenant lues de façon bornée par le superviseur décrit ci-dessous.


### Supervision du lanceur Bubblewrap et de son sous-arbre

`supervise_blocked_bubblewrap` prend le `Child` rendu par le lanceur et conserve la supervision dans le cgroup d'exécution. Deux lecteurs concurrents drainent stdout et stderr ; chacun ne conserve que la limite demandée et signale la troncature, tout en continuant à vider le pipe pour éviter de bloquer le processus.

Le superviseur surveille `try_wait`, le délai et le jeton d'annulation. Des paramètres invalides déclenchent également une tentative de terminaison du cgroup avant le retour d'erreur, afin de ne pas abandonner un processus déjà lancé. En cas de délai ou d'annulation, il écrit dans `cgroup.kill`, attend que `cgroup.events` indique `populated 0`, puis récolte le processus direct. Après une sortie normale de Bubblewrap, il effectue également cette terminaison/vérification : le processus invité peut avoir laissé des descendants dans le cgroup ou des descripteurs de sortie ouverts.

Si la terminaison du cgroup échoue ou expire, l'erreur est remontée comme nettoyage non confirmé ; le kill du processus Bubblewrap seul n'est utilisé qu'en mesure de dernier recours, avec une attente de récolte bornée à cinq secondes, et n'est jamais présenté comme une terminaison complète de l'arbre. La sortie n'est donc pas renvoyée comme résultat propre lorsque le nettoyage n'a pas été vérifié.

Le statut de sortie est converti via `ProcessStatus` dans `execution.rs`. La lecture Linux utilise des lecteurs non bloquants interruptibles propres au module : ils peuvent être arrêtés et joints même si le kill cgroup échoue et que des descendants gardent les pipes ouverts. Après confirmation du cgroup vide, le superviseur laisse au plus une seconde pour vider les pipes ; si un descripteur a été transmis hors de l'arbre, il arrête les lecteurs et marque la sortie comme tronquée plutôt que de bloquer indéfiniment. Deux tests unitaires vérifient la limite de capture et l'arrêt avant EOF. Les tests de bout en bout avec un vrai cgroup v2 délégué restent nécessaires ; aucun test n'a été exécuté dans cet environnement et aucune validation d'exécution n'est revendiquée.

### Transmission des handles de répertoire à Bubblewrap

Le montage doit être construit à partir des descripteurs de répertoire conservés,
et non à partir des chemins sources enregistrés dans `MountPlan`. Bubblewrap
fournit `--bind-fd FD DEST` et `--ro-bind-fd FD DEST` depuis la version
upstream 0.10.0. Primo retient toutefois **0.12.0 comme version minimale** :
cette version apporte la résolution sûre des chemins et le montage via
`bind_mount_fd()` nécessaires au contrat de montage par descripteur. Une
version 0.10 ou 0.11 ne satisfait donc pas le prérequis, même si elle reconnaît
les options. Un backport ne pourra être accepté qu'après identification du
commit exact et tests équivalents. La simple présence de l'exécutable ne suffit
pas : la vérification de version et de l'option fait partie du préflight.

Références amont :
- https://github.com/containers/bubblewrap/releases/tag/v0.10.0 (introduction des options FD) ;
- https://github.com/containers/bubblewrap/releases/tag/v0.12.0 (résolution sûre et évolution des montages par FD) ;
- https://github.com/containers/bubblewrap/blob/main/bubblewrap.c (analyse des options et vérification après montage) ;
- https://github.com/containers/bubblewrap/issues/755 (discussion amont sur les limites du montage par FD).

Le lanceur épingle aussi le binaire Bubblewrap : il canonicalise le chemin,
ouvre le fichier final sans suivre un lien, conserve le descripteur et exécute
par `/proc/self/fd/N`. Le fichier doit être régulier, exécutable, possédé par
root et non inscriptible par groupe/autres. Le lanceur passe
`--die-with-parent` : Bubblewrap pose lui-même `PR_SET_PDEATHSIG` sur son
monitor après la perte des privilèges, puis sur le processus sandbox avant
l'exécution. La sonde `--version` s'exécute depuis le même descripteur épinglé ;
sa sortie est bornée à 256 octets et à cinq secondes. Le parseur accepte
`major.minor.patch` stable et refuse toute version antérieure à 0.12.0.
Aucune dépendance n'a été ajoutée : `serde_json` était déjà une dépendance du
crate et sert à lire le JSON `--info-fd`.

Bubblewrap applique ses bind mounts de répertoires de manière récursive
(`BIND_RECURSIVE` dans `setup_op_bind_mount_fd`). Les sous-montages présents
sous une source seraient donc eux aussi visibles dans le sandbox, même si le
handle racine est correctement épinglé. Avant le spawn, le lanceur lit
`/proc/self/mountinfo` avec la limite de taille existante et refuse tout
point de montage strictement descendant d'une source du plan. Le point de
montage égal à la racine source est permis. Une sortie mountinfo vide,
malformée ou trop grande entraîne un refus, jamais un fallback permissif.

Référence amont : https://github.com/containers/bubblewrap/blob/v0.12.0/bubblewrap.c
(le helper `setup_op_bind_mount_fd` active `BIND_RECURSIVE`).

Le contrat de `--block-fd` permet une vérification plus forte : dans Bubblewrap
0.12.0, le blocage intervient après `setup_newroot` et la configuration des
montages, après la perte des privilèges, mais avant l'exécution de la commande
(`bubblewrap.c`, autour de `drop_privs` et de la lecture de `opt_block_fd`).
Le parent lit donc `/proc/PID/mountinfo` et `/proc/PID/root/DEST` pendant que
Bubblewrap est encore bloqué. Pour chaque destination, il exige un unique point
de montage, l'option ro/rw attendue, l'absence de sous-montage non planifié et
l'identité device/inode exacte avec le handle source. Toute divergence tue et
attend le lanceur sans libérer la barrière. Bubblewrap effectue lui-même une
vérification device/inode après chaque bind-fd ; le contrôle parent ajoute la
vérification du mode d'accès et de la topologie finale.

Références amont précises :
- https://github.com/containers/bubblewrap/blob/v0.12.0/bubblewrap.c#L924-L940
- https://github.com/containers/bubblewrap/blob/v0.12.0/bubblewrap.c#L1281-L1305
- https://github.com/containers/bubblewrap/blob/v0.12.0/bubblewrap.c#L3118-L3138
- https://github.com/containers/bubblewrap/blob/v0.12.0/bubblewrap.c#L3190-L3205
- https://github.com/containers/bubblewrap/blob/v0.12.0/bubblewrap.c#L3388-L3398
- https://github.com/containers/bubblewrap/blob/v0.12.0/bubblewrap.c#L3490-L3500

Le contrat de transmission est le suivant :

1. Le workspace ouvre chaque source autorisée relativement à son handle racine,
   sans suivre les liens symboliques, et conserve le `File` obtenu jusqu'à la
   fin de la préparation du montage.
2. Le descripteur reste `CLOEXEC` dans le processus Primo. Au lancement de
   Bubblewrap, seul le processus enfant doit rendre les descripteurs explicitement
   sélectionnés héritables, dans le chemin `pre_exec` de la commande. Il ne faut
   jamais retirer `CLOEXEC` sur le handle du parent : cela créerait une fenêtre
   de fuite vers d'autres exécutions concurrentes.
3. Le backend passe le numéro de descripteur et la destination sandbox dans
   `--bind-fd` ou `--ro-bind-fd`. Les handles restent possédés par le parent
   Rust pendant le spawn et la préparation ; la copie héritée est utilisée par
   Bubblewrap. Les autres descripteurs restent fermés à l'exec.
4. Le backend ne lance jamais un montage source avec `--bind SRC DEST` ou
   `--ro-bind SRC DEST` lorsque l'identité du répertoire dépend du handle
   Workspace. Un chemin canonique n'est pas un substitut à un handle épinglé.

Une nuance de sécurité doit rester documentée : Bubblewrap ne peut pas monter
directement un descripteur provenant de l'autre user namespace. Son implémentation
résout donc le chemin magique `/proc/self/fd/FD`, effectue le bind mount, puis
compare le couple périphérique/inode du montage obtenu avec celui du descripteur
fourni. En cas de divergence, elle interrompt la configuration. Cette vérification
post-montage est une partie essentielle du contrat ; il ne faut ni la contourner,
ni supposer que le simple passage de `--bind-fd` rend toute version ou tout
fork de Bubblewrap équivalent.

La fermeture des descripteurs par Bubblewrap est également explicite : le
descripteur associé à l'opération de bind est conservé pendant la configuration,
puis fermé après le montage vérifié. Le backend doit néanmoins tester le
comportement sur la version minimale retenue, notamment avec plusieurs handles,
des montages imbriqués refusés par le plan, et une substitution concurrente du
chemin d'origine.

Tests requis avant intégration au lanceur :

- un test de commande vérifie que chaque bind utilise le bon numéro de FD et
  l'option lecture seule ou lecture-écriture attendue ;
- un test de spawn prouve que le FD est `CLOEXEC` dans Primo et hérité seulement
  par le processus Bubblewrap sélectionné ;
- un test réel lance Bubblewrap avec un handle ouvert, renomme puis remplace le
  chemin source avant le montage, et vérifie que le contenu monté correspond
  toujours à l'objet ouvert initialement ;
- un test négatif vérifie qu'une version sans `--bind-fd`, un FD invalide ou
  un échec de vérification du montage interdit tout lancement Cargo.

Le lanceur `spawn_blocked_bubblewrap` accepte une liste explicite de références
vers les `File` à hériter. Avant le spawn, il vérifie que chaque handle désigne
un répertoire, que son FD n'est pas 0/1/2 et qu'il est encore `CLOEXEC` dans le
parent. Dans le `pre_exec` du seul enfant, il retire `FD_CLOEXEC` uniquement
pour cette liste. Le parent ne modifie donc jamais les flags de ses propres
handles ; les autres descripteurs ne sont pas rendus héritables par ce helper.
Une erreur de validation refuse le spawn.

`MountPlan` conserve désormais un handle ouvert dans chaque `BindMount`.
`add` ouvre les sources absolues composant par composant sans suivre de lien
symbolique et compare l'identité device/inode du handle avec celle observée
pendant la validation. `add_workspace_directory` ouvre un chemin relatif depuis le handle racine
existant ; `add_pinned` permet aussi de fournir directement un handle déjà
conservé par `Workspace` et refuse si le chemin ne désigne plus le même objet.
Le plan refuse aussi deux handles vers le même inode, même si leurs graphies
de chemin diffèrent, ainsi que les sources qui se recouvrent lexicalement.
`bubblewrap_arguments` construit les options `--bind-fd` ou `--ro-bind-fd`
et renvoie dans le même ordre la liste exacte des handles à transmettre au
lanceur. Le plan possède les handles pendant toute sa durée de vie.

Les tests unitaires couvrent le remplacement du chemin après pinning (le handle
continue de lire le répertoire initial), l'association FD/destination/access
dans les arguments, le refus d'un handle Workspace dont le chemin a été
remplacé, l'héritage du FD dans l'enfant, la conservation de `CLOEXEC` dans
le parent, et le refus des fichiers ordinaires ou des handles non-`CLOEXEC`.
Ils testent les primitives et leur composition, pas encore un montage réel.

Le pont entre `MountPlan` et `spawn_blocked_bubblewrap` est maintenant
encapsulé : le lanceur reçoit directement le plan et génère lui-même les
arguments bind-fd ainsi que la liste des handles à hériter. Il refuse les
options bind-fd fournies séparément, ainsi que les montages hôtes path-based
(`--bind`, `--ro-bind`, `--dev-bind`, `--file`, etc.) qui contourneraient
le plan. Il exige `--unshare-user`, `--unshare-pid` et un séparateur `--`
explicite. La politique réseau est un paramètre typé du lanceur : `Deny`
injecte `--unshare-net`, `Allow` ne le fait pas, et les options caller
`--unshare-net`, `--share-net` ou `--unshare-all` sont refusées pour éviter
qu'elles contournent cette décision. Il injecte lui-même `--proc /proc` et
réserve cette destination :
aucun montage du plan ni aucune option caller ne peut la remplacer. Les
arguments de Cargo après le séparateur ne sont pas interprétés comme des
options Bubblewrap.

Le répertoire fourni doit être un cgroup v2 de type `domain`, vide,
sans contrôleurs activés pour des enfants et sans sous-cgroup : le lanceur
refuse toute autre configuration avant le spawn. Après validation, le lanceur applique
les valeurs `memory.max` et `pids.max` issues de `ResourceLimits`, puis exige
une relecture exacte des deux contrôles avant tout spawn. L'absence d'un
contrôleur, un refus d'écriture ou une valeur différente bloque le lancement. Le même objet `ResourceLimits` est ensuite passé au superviseur :
`wall_time_seconds` et `max_output_bytes` ne peuvent donc pas être remplacés
par des valeurs indépendantes au moment de l'exécution. Un hook `pre_exec` écrit le
PID du broker enfant dans `cgroup.procs` avant l'exec de Bubblewrap ; le
monitor est donc dans le cgroup dès son premier code, et le processus sandbox
hérite de cette appartenance au fork. `--info-fd` fournit ensuite le PID du
processus sandbox ; le parent vérifie l'appartenance des deux PID sans les
déplacer après coup. Enfin, `--block-fd 0` retient le processus sandbox après
le setup des montages et avant l'exécution de la commande. Le
parent attend de constater dans `/proc/PID/syscall` le `read(0, ...)` de cette
barrière ; il vérifie alors `/proc/PID/mountinfo`, les destinations sous
`/proc/PID/root`, l'identité device/inode et les options ro/rw. Toute
divergence ou sous-montage inattendu tue le cgroup et empêche la libération.
Le monitor reçoit aussi `PR_SET_PDEATHSIG`, et `--die-with-parent` lie le
processus sandbox au monitor.

Un watchdog indépendant est démarré avant le hook qui place le monitor dans
le cgroup : il reste donc hors du cgroup qu'il doit pouvoir tuer. Il conserve
un descripteur ouvert de `cgroup.kill` et un socket de contrôle. Le lanceur
attend son octet de disponibilité avant de démarrer Bubblewrap. À la fin d'une
exécution dont le nettoyage a été confirmé, il lui envoie l'octet de
désarmement ; si le broker meurt, ferme le socket ou rencontre une erreur de
contrôle, le watchdog écrit `1\n` dans `cgroup.kill`. Le mode interne
`__sandbox-watchdog` est traité avant l'analyse CLI et vérifie le type de
filesystem, le nom `cgroup.kill`, le type de fichier, le mode d'ouverture
write-only et le type `SOCK_STREAM` du canal. Le `Drop` du propriétaire ferme le
canal puis attend la fin du helper afin de ne pas laisser de zombie ni
interrompre sa demande de kill.

Le wrapper `BlockedBubblewrap` applique aussi un filet de sécurité à sa
propre destruction : il ferme d'abord le canal du watchdog et attend le helper,
puis tente de récolter le processus Bubblewrap direct avec `try_wait`. Si ce
processus est toujours présent après cinq secondes, il tente un kill direct et
une seconde récolte bornée à cinq secondes. Ce mécanisme évite de laisser
volontairement un enfant direct non récolté lors d'un retour anticipé ; il ne
remplace jamais la confirmation `cgroup.events populated=0` pour prouver que
l'ensemble du sous-arbre est terminé.

Le nettoyage d'un échec de bootstrap applique également une borne au réapage :
si `cgroup.kill` ne peut pas être confirmé, le lanceur tente de tuer le processus
Bubblewrap direct puis utilise `try_wait` pendant au plus cinq secondes. Il ne
fait plus de `wait` sans limite dans ce chemin dégradé. L'erreur finale conserve
le motif initial d'échec du cgroup et ajoute, le cas échéant, l'échec du kill
direct ou l'absence de confirmation de sortie. Cela ne transforme jamais le
kill du processus direct en preuve que tout le sous-arbre a disparu. Les tests unitaires couvrent le handshake, le
désarmement sans kill et le kill sur EOF. Le test avec un vrai cgroup délégué
reste nécessaire.

Le cycle de vie possède maintenant un second garde, `CgroupExecutionGuard`, destiné au cgroup d'exécution frère du cgroup de gestion (tous deux enfants du parent délégué). Cette disposition est importante : le superviseur reste dans le cgroup de gestion, tandis que le parent distribue les contrôleurs `memory` et `pids` à ses enfants ; le cgroup d'exécution peut ainsi recevoir les limites sans placer le superviseur dans un cgroup qui distribue lui-même des contrôleurs.

La création du garde exige un parent `domain`, vide en processus, avec les deux contrôleurs requis effectivement activés pour ses enfants. `apply_limits()` applique `memory.max` et `pids.max` et ne marque le garde prêt qu'après lecture exacte des deux valeurs. L'accès destiné au lancement (`launch_directory()`) est refusé tant que cette vérification n'a pas réussi. En cas d'écriture partielle, le garde reste possédé et une nouvelle tentative réapplique les mêmes valeurs. Le coordinateur expose cette reprise par `apply_execution_limits()` sans recréer ni perdre le handle du child. `kill_and_remove(timeout)` vérifie l'identité du child, écrit `cgroup.kill`, attend `cgroup.events populated=0`, puis retire le child ; toute erreur conserve le garde pour permettre une nouvelle tentative. L'opération réussie devient idempotente.

Ce garde ne lance pas lui-même Bubblewrap et ne libère pas la lease parent : l'appelant doit lui passer le handle renvoyé par `launch_directory()`, attendre la fin de la supervision, puis appeler `kill_and_remove`. Ce n'est qu'après le retrait vérifié du cgroup d'exécution que la lease des contrôleurs du parent peut être libérée, puis que `CgroupManagementGuard::restore_supervisor_and_remove` peut restaurer le superviseur et supprimer son cgroup. Les tests ajoutés portent sur les préconditions pures ; ils ne remplacent pas un test réel sur cgroup v2 délégué.

`CgroupSandboxLifecycle` assemble désormais les trois propriétaires sans transfert destructif des ressources. La séquence publique est volontairement explicite : créer le garde de gestion, déplacer et réconcilier le superviseur, activer les contrôleurs et conserver leur lease, créer le garde d'exécution puis vérifier ses limites. Le handle de lancement n'est accessible qu'une fois ces limites vérifiées. Le coordinateur fournit `execute_bubblewrap()`, qui lance puis supervise le processus dans la même opération avec ce handle ; le processus bloqué n'est jamais exposé à l'appelant, ce qui empêche un second lancement dans le même cgroup ou l'association d'un enfant avec un autre handle. Les mêmes `ResourceLimits` stockées à la création servent au lancement et à la supervision. Un lancement tenté rend le cgroup single-shot jusqu'au nettoyage.

Sa méthode `cleanup(timeout)` impose l'ordre inverse requis par cgroup v2 : tuer et retirer le cgroup d'exécution, libérer la lease du parent, puis replacer le superviseur et retirer le cgroup de gestion. Chaque champ n'est vidé qu'après confirmation de son étape ; une erreur laisse donc le propriétaire correspondant dans l'objet pour un nouvel appel. Si l'activation découvre des contrôleurs déjà actifs qui ne sont pas tous possédés par cette opération, la méthode refuse de continuer et conserve toute lease partielle pour nettoyage ; elle ne s'approprie jamais un état préexistant. L'appelant doit garder le contrôle exclusif du parent délégué pendant toute cette séquence.

La préparation des commandes Cargo est maintenant séparée de leur exécution dans `CargoEnvironment::prepare_launch()`. Elle produit une structure `PreparedCargoLaunch` contenant l'exécutable résolu, les arguments avec `--manifest-path`, le répertoire de travail et l'environnement allowlisté (dont `CARGO_TARGET_DIR` et le mode hors ligne pour la vérification). Le runner local consomme cette même structure ; le futur backend Linux pourra donc réutiliser la préparation sans dupliquer la résolution des toolchains ni reconstruire une allowlist différente. Ces chemins restent des chemins hôtes : l'adaptateur devra les mapper via des handles retenus dans le `MountPlan` avant de les transmettre à Bubblewrap.

Le broker possède maintenant un constructeur de production `ExecutionBroker::system_with_sandbox_backend`. Il conserve le runner local pour les décisions qui ne demandent pas le backend et route les décisions restreintes exclusivement vers le backend fourni ; le test `isolated_execution_is_owned_by_backend_not_host_runner` utilise ce constructeur de production plutôt que le constructeur réservé aux tests. Ce point rend l'injection possible, mais ne constitue pas encore une implémentation Linux prête à l'emploi : la création du handle parent délégué, la résolution de l'environnement Cargo et la construction du plan de montages doivent encore être fournies par le futur adaptateur Linux.

Le backend complet n'utilise toutefois pas encore ce chemin depuis
`ExecutionBroker`. Le contrat de confiance du binaire et la sonde `--version`
sont intégrés au lanceur, mais il manque encore le test d'intégration avec
Bubblewrap réel et un cgroup v2 délégué, l'orchestration complète du cycle
de vie des cgroups et des limites (notamment le stockage), les namespaces
additionnels, le branchement de la politique réseau au backend et la
préparation de l'environnement invité. Tant que ces étapes ne sont pas
réalisées, aucune capacité sandbox n'est annoncée et
`restricted`/`strict` restent indisponibles.
