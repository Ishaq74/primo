# Primo Lint

Primo Lint is the Rust library and command-line tool for analyzing Rust projects and Markdown documentation.

## Build

```bash
cargo build --workspace
```

The package provides a reusable library (`primo_lint`) and a binary (`primo`). Its declared minimum supported Rust version (MSRV) is 1.85.

## CLI

```bash
primo lint
primo lint .
primo lint README.md
primo lint ./src
primo lint rust
primo lint markdown
primo lint all
primo lint --list-rules
primo lint --explain MD001
primo lint --format json
primo lint --deny warnings
primo lint --diff
primo lint --fix
primo lint --security-profile local --allow-external-execution --allow-network
```

Selectors `rust`, `markdown`, and `all` analyze the current directory. Any other target is treated as a path. Because these selector words are reserved, use an explicit relative path such as `./rust` to analyze a directory with one of those names.

### Options

- `--format human|json`: output format; defaults to human.
- `--list-rules`: list native Primo rules and the additional Clippy policies enabled by default.
- `--explain RULE_ID`: explain one known rule.
- `--fix`: apply supported safe automatic fixes. No files are modified without this option.
- `--diff`: print a unified preview of supported fixes without writing.
- `--security-profile local|restricted|strict`: select the requested security profile. `local` uses host privileges and is not a sandbox; `restricted` and `strict` refuse external execution until a backend proves the required capabilities.
- `--allow-external-execution`: explicitly authorize Cargo checks, which may execute project build scripts and procedural macros. The old `--trust-cargo-execution` spelling remains a compatibility alias.
- `--allow-network`: explicitly permit host network access in the `local` profile. Network access is denied by default; when no backend can enforce denial, the policy refuses execution.
- `--cargo-timeout-seconds N`: override the per-command Cargo deadline (1–600 seconds; default 120). This only has an effect when external execution is explicitly authorized.
- `--config PATH`: load an explicit TOML configuration.
- `--exclude PATH`: exclude a path; may be repeated.
- `--deny warnings`: make warnings blocking.
- `--verbose`: include analyzer states and help text.
- `--quiet`: print only errors and incomplete-analysis notices in human output; JSON output always retains the complete report.

`--fix` and `--diff` are mutually exclusive. Rule listing and explanation do not accept a target path.

## Configuration

The optional configuration file is discovered at `.primo/lint.toml` in the target directory or one of its parents, or can be supplied with `--config`.

```toml
exclude = ["generated", "fixtures/large"]

[markdown]
enabled = true

[rust]
enabled = true

[rules]
disable = ["MD001"]

[rules.severity]
MD045 = "error"
"clippy::dbg_macro" = "info"
```

Explicit CLI exclusions are added to configured exclusions. Built-in directory exclusions include VCS metadata and generated/build directories such as `.git`, `target`, `node_modules`, `vendor`, `dist`, and `build`.

### Configuration trust boundary

Repository configuration is intentionally limited to lint behavior:

| Setting | Classification | May the repository configure it? |
|---|---|---|
| `exclude` | Functional | Yes |
| `markdown.enabled`, `rust.enabled` | Functional | Yes |
| `rules.disable`, `rules.severity` | Functional | Yes |
| `custom_rules` | Functional, declarative literals only | Yes |
| `cargo_timeout_seconds` | Security/operational limit | No |
| Security profile, execution permission, network policy | Security policy | No |
| Filesystem scope, resource ceilings, sandbox capabilities | Security policy | No |

Unknown security-related keys are rejected by the strict configuration decoder (`deny_unknown_fields`); they are never silently accepted. The CLI and the trusted library caller are the only sources for execution permission and profile selection. A repository may request ordinary lint behavior, but it cannot authorize a process, change the profile, enable network access, or raise a security ceiling.

### Configuration precedence

Configuration is loaded as one source, not merged from several files:

1. An explicit `--config PATH` completely selects that file and disables automatic discovery.
2. Without `--config`, Primo searches from the target directory (or the target file's parent) upward and uses the first `.primo/lint.toml` it finds.
3. If no file is found, built-in defaults apply.
4. Repeated `--exclude` CLI arguments are added to the exclusions from the selected file; they do not replace them.
5. `--cargo-timeout-seconds` is a trusted CLI override; without it the deadline is 120 seconds. The selected `SecurityPolicy` supplies a hard ceiling, and the effective deadline cannot exceed it. Repository configuration cannot set this value.
6. Rule enablement and severity are controlled by the selected file's `[rules]` table. Severity overrides are applied to diagnostics after analyzers run; disabled rules are removed from the report. `--deny warnings` changes the exit decision, not a rule's configured severity.

Automatic discovery starts from the canonical workspace root opened by Primo and walks its actual filesystem ancestors. If the supplied target path reaches the workspace through a symlinked parent, configuration lookup follows the resolved workspace hierarchy rather than unrelated lexical ancestors of the input spelling. An explicit `--config PATH` remains an explicit caller-selected path.

Unknown native rule identifiers are rejected. Upstream Clippy identifiers, rustc error codes, `RUSTC`, and `RUSTFMT` can also be configured.

### Declarative custom rules

Custom rules are declared in the same TOML configuration. They use literal substring matching only; Primo does not load scripts, execute user-defined code, or evaluate regular expressions. Configuration is limited to 256 rules, 256 bytes per literal, 1,024 bytes per message, 16 extensions per rule, and 10,000 matches per file/rule and 25,000 diagnostics per analyzer. Preference findings cannot be assigned error severity, including through a severity override. Text analyzers skip individual source files larger than 32 MiB and report partial analysis rather than allocating unbounded source buffers. This keeps rule execution deterministic and avoids regex backtracking/resource-exhaustion risks.

```toml
[[custom_rules]]
id = "CUSTOM_TODO"
contains = "TODO"
message = "Remove TODO markers before release."
severity = "warning"
kind = "recommendation"
extensions = ["rs", "md"]
```

- IDs must start with `CUSTOM_` and contain only uppercase ASCII letters, digits, and underscores.
- IDs must be unique within the configuration.
- `contains` is a literal, case-sensitive substring of 1–256 bytes.
- `message` is required and limited to 1,024 bytes.
- `severity` accepts `error`, `warning`, `info`, or `hint`.
- `kind` accepts the finding kinds listed above and defaults to `recommendation`.
- `extensions` is an optional allow-list without leading dots; omitted means all discovered supported files.

A match produces one diagnostic per occurrence, with one-based line and Unicode-character column positions. Custom rules do not propose automatic fixes. Invalid definitions fail configuration validation before any analyzer is run. Literal matching is intentionally modest: it does not support syntax-aware patterns, regular expressions, or arbitrary plugin code.

## Library interface

The library exposes one main operation:

```rust
use primo_lint::{LintEngine, LintRequest};

let report = LintEngine::new().run(LintRequest::new(".")).unwrap();
```

The report contains a versioned schema, summary, diagnostics, and one result per analyzer. Analyzer execution failures are not disguised as source findings. If a discovered Markdown file or a local fragment target cannot be read, Markdown analysis continues for the remaining files and is marked `partial` rather than claiming that the unreadable content was verified. The JSON contract is documented in `docs/lint-report.schema.json`.

`Diagnostic` fields are public for report construction and serialization. Callers constructing or deserializing diagnostics are responsible for preserving the data invariants: non-empty analyzer, rule identifier, and message; one-based non-zero line and column values when present; and a column only when a line is present. Diagnostics emitted by `LintEngine` satisfy these invariants.


### Security policy model

The library API separates the requested profile, caller permission, backend capabilities, and effective guarantees. The default request does not authorize external commands. The default network policy is deny; if the active backend cannot enforce that restriction, authorization fails closed. The policy's default wall-time ceiling is 600 seconds; the functional Cargo timeout defaults to 120 seconds and cannot exceed that security ceiling.

A local execution is intentionally unconfined: it uses the host filesystem permissions and has no sandbox guarantee. To opt in to that behavior, both execution and network access must be explicitly authorized:

```rust
use primo_lint::{
    ExecutionPermission, LintEngine, LintRequest, NetworkPolicy, SecurityPolicy,
    SecurityProfile,
};

let mut request = LintRequest::new(".");
request.security_policy = SecurityPolicy::for_profile(SecurityProfile::Local)
    .with_network_policy(NetworkPolicy::Allow);
request.execution_permission = ExecutionPermission::Granted;

let report = LintEngine::new().run(request)?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

The previous public field `LintRequest::trust_cargo_execution` has been removed. Migrate it by replacing `true` with the explicit `execution_permission` and selecting a profile and network policy. This is an intentional API change: a boolean must not silently stand in for consent, network policy, and isolation.

`restricted` requires verified network, workspace-filesystem, process-tree, and resource controls. `strict` additionally requires syscall filtering and a verified backend. No production sandbox backend is available yet, so both profiles currently refuse external execution even when the caller grants permission. The policy model does not claim that requested guarantees have been activated: the execution decision carries separately reported effective guarantees.

Repository configuration cannot select a security profile, grant execution permission, allow network access, or weaken resource limits. These controls belong to the trusted caller and the future sandbox backend, not `.primo/lint.toml`.

## Finding model

Finding kind and severity are independent.

Kinds:
- Defect
- Rule violation
- Risk
- Inconsistency
- Convention
- Preference
- Recommendation

Severities:
- Error
- Warning
- Info
- Hint

A preference or recommendation is not automatically a technical error.

## External execution boundary

Every external process request—including Cargo verification, dependency acquisition, and the Rustup toolchain preflight—is owned by the internal `ExecutionBroker`. It centralizes process creation, output capture, timeout handling, cancellation, and best-effort child cleanup. Analyzer code cannot construct a `Command` directly.

### Broker and toolchain

Cargo is resolved to an absolute executable path from the caller's `PATH`, falling back to the selected Rustup toolchain's Cargo binary. Primo canonicalizes the target for project-containment checks but preserves the original shim path when invoking it, because Rustup proxies dispatch according to the executable name (`cargo`, `rustc`, and so on). This establishes path identity, not cryptographic authenticity; the caller's installed host toolchain remains a trust input. Relative PATH entries and executables inside the analyzed project are rejected. Compiler and subcommand tools are resolved beside Cargo where possible, otherwise from the selected toolchain's `bin` directory. Only the curated tool directories are passed to child processes; the original host `PATH` is not inherited.
When Rustup is installed, Primo pins `RUSTUP_TOOLCHAIN` from the caller's explicit environment value or the result of `rustup show active-toolchain` executed from the isolated working directory. It does not parse Rustup's internal `settings.toml` format. If no active toolchain can be established, preparation is refused. Rustup override files in any ancestor of the isolated working directory also cause refusal, as do active Rustup directory overrides reported by the CLI. The probe has a five-second timeout and an 8 KiB output limit per stream.

### Environment and Cargo configuration

Cargo runs from a private temporary working directory with a cleared, explicit environment allowlist. It uses a private per-run `CARGO_HOME`, a separate temporary `CARGO_TARGET_DIR` for each Cargo root, and a private temporary directory. Child stdin is closed so build scripts cannot read from the invoking terminal. Host credentials, Cargo configuration, Git system/global config, compiler wrappers, proxy variables, and arbitrary Rust flags are not forwarded. The selected toolchain and platform variables needed by Windows MSVC or the macOS SDK are the only additional host configuration passed through.

Cargo discovers configuration from its current directory and parents. Primo refuses if a Cargo config file exists in any ancestor of the isolated working directory; this prevents ambient host configuration from being loaded at preflight. Because the local profile has no OS sandbox, this check is not a race-proof boundary against a concurrent host process. The repository's `.cargo/config` and `rust-toolchain.toml` are not consulted because Cargo runs outside the project directory and the selected toolchain is pinned. The explicit manifest path still identifies the project. Private registries or toolchains requiring repository configuration are not supported by this isolated path and fail closed.

### Dependency preparation and build

When a package or workspace lockfile exists, `cargo fetch --locked` is a separate, explicitly network-authorized preparation operation. It downloads dependencies without compiling project targets or running their build scripts. If no lockfile exists, Primo skips fetching and lets the locked verification commands report the missing-lockfile condition without creating one. Check and Clippy then use `--locked --offline` and the same per-run temporary cache. The cache is deleted after the analysis and is not reused across runs. The lockfile must already be consistent; Primo will not create or update `Cargo.lock`. `CARGO_NET_OFFLINE` prevents Cargo's own network access during verification; it does not prevent build scripts from opening raw network connections. In the local profile, those scripts still have host network access because the caller explicitly authorized it.

The existing `tempfile` crate is moved from dev-only to runtime use so Primo can create a private temporary Cargo home and per-project target directories; no new third-party crate was added. See the [Cargo configuration reference](https://doc.rust-lang.org/cargo/reference/config.html), [Cargo fetch command](https://doc.rust-lang.org/cargo/commands/cargo-fetch.html), and Rustup's [toolchain override reference](https://rust-lang.github.io/rustup/overrides.html). Unix process-group termination and Windows `taskkill /T` remain best-effort lifecycle controls, not guarantees against detached descendants.

Library callers can cancel an in-progress request from another thread by cloning its cancellation handle before calling `LintEngine::run`:

```rust
use primo_lint::{CancellationToken, LintEngine, LintRequest};

let cancellation = CancellationToken::new();
let mut request = LintRequest::new(".");
request.cancellation = cancellation.clone();

// Another thread may call cancellation.cancel() while run() is executing.
let _ = LintEngine::new().run(request);
```

## Analyzer behavior

Diagnostics are sorted deterministically by path, line, column, rule identifier, and message. Markdown is parsed structurally with source offsets and a single-pass line index. Unsupported C0/DEL control characters are normalized to one-byte spaces for parsing, preserving offsets against the original file and preventing malformed control sequences from crashing the parser. MD019 detects repeated spaces after ATX heading markers and offers a safe whitespace-only correction. Local links are checked against the filesystem; repeated references to the same Markdown target reuse one parsed heading index. Heading fragments use generated lowercase slugs, with numeric suffixes for duplicate headings. External URLs are not fetched.

Rust analysis always parses discovered `.rs` files natively using `syn`, independently of Cargo. Native rules report syntax errors, `unwrap()`/`expect()` method calls, unsafe blocks without an immediately preceding `SAFETY:` comment, public unsafe APIs without a rustdoc `# Safety` section, explicit `panic!`/`unreachable!` macros, and qualified `mem::forget`, `mem::transmute`, and `mem::zeroed` calls. The memory API checks are syntax-level heuristics: aliases imported under another name are not resolved. These are syntax-level heuristics: method names are not type-resolved, so a user-defined method named `unwrap` can be flagged. The checks do not compile the project or expand procedural macros.

Cargo analysis discovers the nearest ancestor manifest, runs `cargo fetch --locked` as an explicitly network-authorized preparation phase when a package or workspace lockfile exists, then invokes Cargo check and Clippy with `--locked --offline`, plus rustfmt in check mode, only after the typed security policy has produced execution decisions. When a scanned directory contains multiple independent nested Cargo projects and no enclosing manifest, each discovered project is checked separately; diagnostic paths are qualified with their project root to avoid collisions. The lockfile must already be consistent; Primo will not create or update `Cargo.lock`. Build artifacts and dependency caches are written to a private per-run temporary directory, not the repository's `target` directory. Primo enables the Clippy policies `clippy::todo`, `clippy::unimplemented`, and `clippy::dbg_macro` in addition to Clippy's default set. A Rust file outside a Cargo project is reported as a partial analysis rather than a successful workspace check. Clippy and rustfmt must already be installed; Primo never installs tools.

**Trust and execution boundary:** external commands are disabled unless `--allow-external-execution` is explicitly supplied. The `local` profile also requires explicit `--allow-network` because no network-isolation backend is currently available; it then runs with host filesystem privileges and makes no sandbox claim. `restricted` and `strict` fail closed because no backend currently provides their required capabilities. Cargo check and Clippy can execute package build scripts and procedural macros. Each Cargo process has a configurable 1–600-second deadline (120 seconds by default) and stdout/stderr capture is capped at 4 MiB per stream. On Unix, Primo starts Cargo in a dedicated process group and kills that group on timeout; on Windows, it uses `taskkill /T` where available and then kills the direct child. This is process lifecycle control, not a filesystem/network sandbox. Build scripts may still access files and the network while running. The `--locked` option protects the dependency lockfile; it does not constrain build-script side effects. For untrusted projects, do not use the local profile. Restricted and strict remain unavailable until their platform backends are implemented and verified.

## Fix safety

Normal analysis is read-only. When `--fix` is requested, Primo applies validated safe edits, reruns the analyzers, and repeats for up to eight passes because one correction can reveal another rule violation. Supported safe automatic fixes currently include MD018 (insert the missing space after an ATX heading marker), MD022 (blank lines around headings), MD031 (blank lines around fenced code blocks), MD032 (blank lines around lists), and MD047 (add a missing final newline). Fixes carry a fingerprint of the complete source snapshot and are validated against that snapshot, expected text, UTF-8 boundaries, edit bounds, and overlap before any write begins. The fingerprint is an accidental-change detector, not a cryptographic security primitive.

All modified file contents are validated before writes start. On Unix, each file is reopened relative to the pinned parent-directory handle and checked against both its original inode identity and exact contents. Primo writes a unique temporary file in that same directory, preserves the original owner, group, and mode bits, syncs the temporary file, and atomically renames it over the original entry. Files with multiple hard links, a different owner, or no owner-write permission are refused rather than silently breaking link relationships, changing ownership, or bypassing an explicit read-only mode. On non-Unix platforms, the read-only attribute is also respected. On Unix, temporary entries are removed only after an identity check; if cleanup cannot safely remove one, the generated entry name is included in the error. The non-Unix path-based fallback cannot make the same identity guarantee. If preparation of a temporary replacement fails and its partial file cannot be removed, the cleanup failure and exact temporary path are reported alongside the original write error. If a later file conflicts or fails, earlier replacements are rolled back in reverse order only while the installed file identity and contents still match; a concurrent user edit is never deliberately overwritten during rollback.

On Unix, original source bytes (up to 256 MiB aggregate per transaction) are copied into a private `primo-fix-backup-*` temporary directory before the first workspace write. The `files/` subtree mirrors workspace-relative paths, and `manifest.tsv` records the workspace root plus hex-encoded source/backup paths and byte lengths. The manifest is synced before the first replacement, so a forced process interruption leaves enough mapping information for manual recovery without assuming UTF-8 filenames. The directory is explicitly closed after successful apply, complete rollback, or failed snapshot preparation before any workspace write; a cleanup failure is returned with the exact recovery-directory path. The non-Unix fallback keeps a mirrored backup tree but does not yet write this raw-path manifest. If a rollback cannot safely restore a file, the directory is retained and its location is included in the error so the original bytes can be recovered manually. A forced process termination also leaves the temporary directory behind because normal cleanup does not run; it is not a transaction journal and recovery remains manual. If termination occurs while a per-file replacement is being staged, a `.primo-fix-*` temporary entry may also remain beside the source; remove it only after confirming the Primo process has stopped and checking the recovery manifest.

This is atomic per file, not across the whole set. Process termination between replacements can leave a partially applied set, but the original source snapshots remain available in the private temporary directory. The directory entry is not fsynced, so power-loss durability is not claimed. A hostile process can still race the final identity check and rename; this implementation narrows that window but does not claim a kernel-enforced compare-and-swap. Atomic replacement also does not preserve filesystem ACLs, extended attributes, or original file timestamps. On non-Unix platforms, FixEngine retains path-based reads and backup moves. It rechecks exact contents before staging and immediately before moving the original. Installation and restoration use same-volume hard-link creation, which fails rather than replacing an entry that appeared at the destination; temporary and backup links are then removed. If the filesystem does not support hard links, the operation fails safely and retains the original backup when restoration is blocked. This avoids clobbering a concurrent destination entry at the install/restore point, but it does not pin native handles or eliminate path/reparse-point races, so it does not provide equivalent resistance.

The `similar` crate is used only to render unified diff previews; it does not participate in analysis or correction safety.

### Third-party license audit

The complete resolved dependency graph is checked in CI with `cargo-deny` using [`deny.toml`](../deny.toml). The allow-list applies to transitive crates as well as direct dependencies. A new or changed SPDX license expression must be reviewed and explicitly allowed; do not broaden the list just to make CI pass. `cargo-deny` is a CI development tool, not a Primo runtime dependency.

Run the same check locally from this directory with `cargo deny check licenses` after installing `cargo-deny`.

### Dependency inventory

The direct dependencies are intentionally limited to libraries that provide a capability the standard library does not offer. Versions are resolved and pinned by `Cargo.lock`; the license expressions below are the upstream SPDX declarations for the selected crates.

| Crate | Scope | Why it is present | Declared license |
|---|---|---|---|
| `clap` | Runtime | Typed CLI parsing, help, and argument validation. | MIT OR Apache-2.0 |
| `pulldown-cmark 0.13.6` | Runtime | CommonMark event parser with source byte ranges; avoids fragile Markdown-only regular expressions. | MIT |
| `serde`, `serde_json` | Runtime | Stable typed configuration/report serialization and machine-readable Cargo diagnostic decoding. | MIT OR Apache-2.0 |
| `syn` | Runtime | Rust syntax tree and visitor API for native syntax-level analysis without compiling or executing project code. | MIT OR Apache-2.0 |
| `proc-macro2` | Runtime | Source span locations used to report native Rust line and column positions. | MIT OR Apache-2.0 |
| `toml` | Runtime | Strict TOML configuration decoding. | MIT OR Apache-2.0 |
| `similar` | Runtime | Unified diff rendering only; it is not part of fix validation. | Apache-2.0 OR MIT |
| `libc` | Unix only | Root-relative `openat` file access without following symlinks, plus process-group setup and termination for bounded Cargo subprocess execution. | MIT OR Apache-2.0 |
| `tempfile` | Runtime and tests | Private per-run Cargo home/target directories plus isolated filesystem fixtures. | MIT OR Apache-2.0 |

Cargo.lock also records transitive dependencies and checksums. The table above inventories direct dependencies, not every transitive crate. Before publishing a binary or redistributing a bundled dependency set, generate and review a complete license inventory from the resolved lockfile rather than treating this direct-dependency table as a complete third-party notices file. No dependency is installed at runtime by Primo.


## Workspace file access

The Markdown, native Rust, and custom-rule source readers, Markdown fragment checks, Cargo manifest/lockfile discovery, and functional `.primo/lint.toml` configuration reads use an opened `Workspace` root rather than trusting path strings at read time. On Linux and macOS, Primo opens the root component by component from `/`, retains its directory descriptor, and resolves each source component with `openat`, `O_NOFOLLOW`, and `O_DIRECTORY` for intermediate directories. Directory enumeration uses `fdopendir` on a fresh directory handle. Entries are classified with `fstatat(AT_SYMLINK_NOFOLLOW)`; directories are then opened relative to their parent handle, while regular files are opened through the workspace root only when their contents are read. A symlink substituted after enumeration is therefore not followed. Entry collection is bounded by the existing 100,000-entry ceiling. The final descriptor must refer to a regular file. FIFOs are opened non-blocking and rejected before any read. Reads are bounded to 32 MiB plus one byte so an oversized file is rejected without loading it in full.

This protects source reads, directory traversal, and Markdown link metadata checks against symlink traversal and path replacement after the root handle is established on Linux and macOS. Unix FixEngine writes also use the pinned parent-directory handle and refuse symlinks, hard-linked files, ownership changes, and detected concurrent edits. Windows still uses the portable path-based discovery/read fallback and path-based FixEngine replacement; it does not yet resist reparse-point races and cannot satisfy a confined profile. On this fallback, failures while removing staged temporary files or empty backup directories are included in the returned fix error with the affected path; errors while enumerating a backup directory are also reported rather than being mistaken for a non-empty directory. Non-empty backup directories are left intact when they may contain the only recoverable original. A hard link reachable inside the workspace refers to the same inode as its other names and is not classified as an escape by the reader; FixEngine refuses to replace multiply linked files to avoid silently breaking that relationship.

On Unix, `openat` does not prevent traversal across mount points or bind mounts installed below the workspace root. This layer does not use a portable no-cross-device resolution primitive, and comparing device IDs would not reliably detect same-filesystem bind mounts. Mount/reparse-point isolation is therefore not guaranteed by `Workspace`; the Linux sandbox must construct and verify its mount namespace separately. A privileged mount-boundary test is not available in the ordinary unprivileged unit-test suite.

On Windows, the current portable implementation rejects observed symlinks and checks the canonical destination, but it does not yet use native handles to prevent reparse-point races. It is not a security boundary and cannot satisfy a confined profile. No platform is considered sandbox-conformant on the strength of this reader alone.

## Resource limits

Directory discovery stops with an explicit error after 100,000 entries. Markdown, native Rust, and custom-rule analyzers do not load an individual source file larger than 32 MiB. Such files are reported as skipped and make the relevant analyzer partial. Custom rule definitions and match output have the additional limits described above. Cargo subprocess output is capped independently at 4 MiB per stream. Dependency caches and build artifacts are temporary and are not reused across analyses. These limits are safeguards, not configurable throughput guarantees.

## Performance measurement

Run the reproducible large-Markdown benchmark with:

```bash
cargo bench --locked --package primo-lint --bench lint_scale
```

It analyzes a generated document containing 10,000 headings, performs one warm-up iteration, and reports the median of ten measured runs. The benchmark reports measurements rather than enforcing a machine-dependent time threshold. Compare results on the same hardware, toolchain, and build profile; do not treat one machine's result as a universal performance guarantee.

## Exit codes
- `0`: analysis completed without blocking findings.
- `1`: blocking findings, denied warnings, or incomplete required analysis.
- `2`: invalid target, configuration, options, or fatal resource access (for example, an unreadable discovery directory). Individual unreadable Markdown files are reported as partial analysis so other files can still be checked.
- `3`: unexpected internal failure.

Warnings do not block by default. Use `--deny warnings` in CI when warnings must fail the command.

## Fuzz testing

The public Markdown and Rust analysis paths have dedicated libFuzzer targets. If the third-party Markdown parser panics on malformed input, Primo contains the panic at the parser boundary and marks that file's Markdown analysis as partial rather than terminating the process. See [the fuzzing guide](lint-fuzzing.md) for local commands, corpus handling, and the bounded weekly CI campaign.

## Security profiles and sandbox support

The external execution policy and its current platform support boundaries are described in [the sandbox backend contract and platform feasibility assessment](lint-sandbox-contract.md). A successful policy check or a local-profile execution is not a claim of OS isolation. Restricted and strict execution remain unavailable until a platform backend passes its adversarial conformance suite.