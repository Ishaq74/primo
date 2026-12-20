use primo_lint::{LintEngine, LintRequest, Selection};
use std::{fs, hint::black_box, time::Instant};

fn main() {
    let directory = tempfile::tempdir().expect("create benchmark directory");
    let document = directory.path().join("large.md");
    let mut source = String::from("# Benchmark document\n\n");
    for index in 0..10_000 {
        source.push_str(&format!(
            "## Section {index}\n\nA paragraph for the benchmark.\n\n"
        ));
    }
    fs::write(&document, source).expect("write benchmark document");

    let mut request = LintRequest::new(&document);
    request.selection = Selection::Markdown;
    let engine = LintEngine::new();

    let mut samples = Vec::with_capacity(11);
    for iteration in 0..11 {
        let started = Instant::now();
        let report = engine.run(request.clone()).expect("run Markdown analysis");
        black_box(report);
        let elapsed = started.elapsed();
        if iteration > 0 {
            samples.push(elapsed);
        }
        println!(
            "iteration {iteration}: {:.3} ms",
            elapsed.as_secs_f64() * 1_000.0
        );
    }
    samples.sort_unstable();
    println!(
        "median (10 measured iterations, 10,000 headings): {:.3} ms",
        samples[samples.len() / 2].as_secs_f64() * 1_000.0
    );
}
