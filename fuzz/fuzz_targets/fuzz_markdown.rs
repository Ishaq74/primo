#![no_main]

use libfuzzer_sys::fuzz_target;
use primo_lint::{LintEngine, LintRequest, Selection};

fuzz_target!(|data: &[u8]| {
    let Ok(directory) = tempfile::tempdir() else {
        return;
    };
    let path = directory.path().join("input.md");
    let source = String::from_utf8_lossy(data);
    if std::fs::write(&path, source.as_bytes()).is_err() {
        return;
    }

    let mut request = LintRequest::new(&path);
    request.selection = Selection::Markdown;
    let _ = LintEngine::new().run(request);
});
