# Primo Lint

Primo Lint is the static-analysis component of Primo. It analyzes Rust source and Markdown documentation through a library API and the `primo lint` command.

## Component boundaries

Everything specific to this component lives here:

- `src/`: library, CLI, discovery, analyzers, rules, and report model.
- `tests/`: CLI, engine, rule, and regression tests.
- `docs/`: user guide, rule reference, report JSON schema, and fuzzing policy.
- `benches/`: reproducible Markdown scale benchmark.
- `fuzz/`: isolated libFuzzer package and targets.

The repository root is a Cargo workspace. Its root manifest only connects this component to the wider Primo repository; the component's package manifest and implementation remain in this directory.

## Use from the repository root

```bash
cargo run --manifest-path lint/Cargo.toml -- lint
cargo run --manifest-path lint/Cargo.toml -- lint README.md
cargo test --locked --workspace
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo bench --locked --package primo-lint --bench lint_scale
```

Cargo-based project checks are disabled unless a trusted caller explicitly authorizes them. Repository lint configuration cannot grant execution, select a security profile, allow network access, or raise execution limits. Network access is denied by default. When explicitly authorized in the local profile, dependency acquisition uses a separate `cargo fetch --locked` step and subsequent checks run offline; this does not sandbox build scripts. Cargo uses a private per-run temporary Cargo home and target directories with an allowlisted environment; this is not an operating-system sandbox.

## Documentation

- [User guide](docs/lint.md)
- [Rule reference](docs/lint-rules.md)
- [JSON report schema](docs/lint-report.schema.json)
- [Fuzzing guide](docs/lint-fuzzing.md)
- [Sandbox backend contract and platform feasibility](docs/lint-sandbox-platform-feasibility.md)

## Current analysis boundary

Rust's native analyzer is syntax/AST based. Type-aware compiler and Clippy diagnostics are available only when Cargo execution is explicitly trusted. Markdown rules are a documented subset, not a claim of full markdownlint parity. The parser dependency is pinned to pulldown-cmark 0.13.6, which includes an upstream fix for a parser-iterator panic; a panic boundary remains as a secondary safeguard in unwind-enabled builds.
