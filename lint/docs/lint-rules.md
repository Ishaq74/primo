# Primo Lint rule reference

Native Markdown rules and the additional Clippy policies enabled by Primo are listed below.

| Rule | Analyzer | Kind | Default severity | Behavior |
|---|---|---|---:|---|
| MD001 | Markdown | Convention | Warning | Heading levels must not skip levels. |
| MD018 | Markdown | Convention | Warning | ATX heading markers must be followed by a space; safe automatic insertion is available. |\n| MD019 | Markdown | Convention | Warning | ATX heading markers must be followed by exactly one space; redundant spaces can be removed automatically. |
| MD022 | Markdown | Convention | Warning | Headings should have blank lines around them; safe automatic spacing edits are available. |
| MD031 | Markdown | Convention | Warning | Fenced code blocks should have blank lines around them; safe automatic spacing edits are available. |
| MD032 | Markdown | Convention | Warning | Lists should have blank lines around them; safe automatic spacing edits are available. |
| MD045 | Markdown | Rule violation | Warning | Images should provide alternative text. |
| MD047 | Markdown | Convention | Warning | Markdown files should end with a newline; a safe automatic fix is available. |
| MD051 | Markdown | Defect | Warning | Local link targets and Markdown heading fragments must exist. |
| clippy::todo | Clippy | Rule violation | Warning | Detect todo!() placeholders. |
| clippy::unimplemented | Clippy | Rule violation | Warning | Detect unimplemented!() placeholders. |
| clippy::dbg_macro | Clippy | Convention | Warning | Detect dbg!() debugging macros. |
| RUSTC | Cargo | Defect | Error | Rust compiler diagnostic without an upstream code. |
| RUSTFMT | rustfmt | Convention | Warning | Rust formatting check failed (only when Cargo execution is explicitly trusted). |
| PRIMO_RUST_MEM_FORGET | Primo Rust | Risk | Warning | Flag qualified `mem::forget` calls that suppress destructors. |\n| PRIMO_RUST_MEM_TRANSMUTE | Primo Rust | Risk | Warning | Flag qualified `mem::transmute` calls that bypass type checks. |\n| PRIMO_RUST_MEM_ZEROED | Primo Rust | Risk | Warning | Flag qualified `mem::zeroed` calls that may create invalid values. |\n| PRIMO_RUST_SYNTAX | Primo Rust | Defect | Error | Rust source cannot be parsed. |
| PRIMO_RUST_UNWRAP | Primo Rust | Risk | Warning | An `unwrap()` call may panic. |
| PRIMO_RUST_EXPECT | Primo Rust | Risk | Warning | An `expect()` call may panic. |
| PRIMO_RUST_UNSAFE | Primo Rust | Risk | Warning | An unsafe block has no immediately preceding `SAFETY:` comment. |
| PRIMO_RUST_UNSAFE_API_DOC | Primo Rust | Risk | Warning | A public unsafe function or method has no rustdoc `# Safety` section. |
| PRIMO_RUST_PANIC | Primo Rust | Risk | Warning | An explicit `panic!` or `unreachable!` path exists. |

Clippy diagnostics retain their upstream lint code. Compiler diagnostics with an upstream code retain that code (for example `E0425`).

Rule identifiers are stable contracts. A removed identifier must not be reassigned to a different rule. Use `primo lint --list-rules` to list known rules and `primo lint --explain RULE_ID` for their guidance.


## Custom rules

Project-defined rules use the `CUSTOM_...` identifier namespace and literal substring matching. They are configured with `[[custom_rules]]` in `.primo/lint.toml`; see [the configuration guide](lint.md#declarative-custom-rules). Custom rules are not executable plugins and cannot currently emit fixes.
