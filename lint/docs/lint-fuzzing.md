# Primo Lint fuzzing

Primo Lint has separate libFuzzer targets for the public Markdown and Rust analysis paths. Each target writes the supplied bytes to an isolated temporary source file and invokes `LintEngine::run`; Rust fuzzing selects native Rust analysis and does not authorize Cargo execution.

## Requirements

- Nightly Rust toolchain (sanitizer support).
- `cargo-fuzz` (`cargo install cargo-fuzz --locked`).
- A supported libFuzzer host (the CI campaign currently runs on Ubuntu).

## Run locally

From the repository root, enter the self-contained lint component first:

```bash
cd lint
cargo +nightly fuzz run fuzz_markdown
cargo +nightly fuzz run fuzz_rust
```

Bounded smoke campaign:

```bash
cargo +nightly fuzz run fuzz_markdown -- -max_total_time=120 -max_len=1048576 -timeout=5
cargo +nightly fuzz run fuzz_rust -- -max_total_time=120 -max_len=1048576 -timeout=5
```

LibFuzzer stores generated corpus entries and crash artifacts below `lint/fuzz/corpus/<target>` and `lint/fuzz/artifacts/<target>`. Preserve and review minimized crash inputs as regression fixtures before fixing a discovered bug. Do not discard a reproducible crash without recording its cause and regression coverage.

## CI policy

The `Fuzz` workflow runs manually or weekly. Each target receives a bounded two-minute campaign, a one-megabyte input limit, a five-second per-input timeout, and a four-gigabyte RSS limit. The time bound makes this a recurring robustness signal, not proof that the input space is exhausted. A green run does not replace deterministic regression tests, code review, or platform-specific validation.

The initial targets exercise the public engine boundary. If a future refactor extracts stable parser/configuration primitives, add focused targets for those primitives rather than exposing private implementation details solely for fuzzing.
