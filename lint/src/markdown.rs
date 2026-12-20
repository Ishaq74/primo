use crate::limits::{MAX_DIAGNOSTICS_PER_ANALYZER, MAX_SOURCE_FILE_BYTES};
use crate::model::{
    source_fingerprint, Diagnostic, FindingKind, Fix, FixSafety, Severity, TextEdit,
};
use crate::workspace::Workspace;
use pulldown_cmark::{CodeBlockKind, Event, HeadingLevel, Options, Parser, Tag, TagEnd};
use std::{
    borrow::Cow,
    collections::{BTreeMap, HashSet},
    panic::{catch_unwind, AssertUnwindSafe},
    path::{Path, PathBuf},
};

#[derive(Debug)]
struct Heading {
    level: u8,
    offset: usize,
    text: String,
}

#[derive(Debug)]
struct Image {
    offset: usize,
    alt: String,
}

#[derive(Debug)]
struct Link {
    offset: usize,
    destination: String,
}

struct DiagnosticSpec {
    offset: usize,
    rule_id: &'static str,
    kind: FindingKind,
    severity: Severity,
    message: String,
    help: Option<String>,
    fix: Option<Fix>,
}

#[derive(Debug, Clone, Copy)]
struct BlockSpan {
    start: usize,
    end: usize,
}

#[derive(Default)]
struct Structure {
    headings: Vec<Heading>,
    images: Vec<Image>,
    links: Vec<Link>,
    fenced_code: Vec<BlockSpan>,
    lists: Vec<BlockSpan>,
}

pub struct MarkdownAnalysis {
    pub diagnostics: Vec<Diagnostic>,
    pub incomplete: Vec<String>,
}

fn push_limited_diagnostic<F>(
    diagnostics: &mut Vec<Diagnostic>,
    incomplete: &mut Vec<String>,
    create: F,
) where
    F: FnOnce() -> Diagnostic,
{
    if diagnostics.len() < MAX_DIAGNOSTICS_PER_ANALYZER {
        diagnostics.push(create());
    } else if !incomplete
        .iter()
        .any(|message| message.contains("diagnostic limit"))
    {
        incomplete.push(format!(
            "Markdown analyzer reached the {MAX_DIAGNOSTICS_PER_ANALYZER} diagnostic limit"
        ));
    }
}

pub fn analyze(path: &Path, source: &str, workspace: &Workspace) -> MarkdownAnalysis {
    // Contain assertions from the third-party parser on malformed input.
    let (structure, parser_failed) =
        match catch_unwind(AssertUnwindSafe(|| parse_structure(source))) {
            Ok(structure) => (structure, false),
            Err(_) => (Structure::default(), true),
        };
    let fingerprint = source_fingerprint(source);
    let mut diagnostics = Vec::new();
    let mut incomplete = Vec::new();
    if parser_failed {
        incomplete.push(
            "Markdown parser panicked on malformed input; structural Markdown checks were skipped"
                .to_owned(),
        );
    }
    let mut fragment_cache: BTreeMap<PathBuf, Option<Vec<String>>> = BTreeMap::new();

    let mut previous_level = 0_u8;
    for heading in &structure.headings {
        if previous_level > 0 && heading.level > previous_level + 1 {
            push_limited_diagnostic(&mut diagnostics, &mut incomplete, || {
                make_diagnostic(
                    path,
                    source,
                    DiagnosticSpec {
                        offset: heading.offset,
                        rule_id: "MD001",
                        kind: FindingKind::Convention,
                        severity: Severity::Warning,
                        message: format!(
                            "heading level jumps from H{previous_level} to H{}",
                            heading.level
                        ),
                        help: Some("Increase heading levels one step at a time.".to_owned()),
                        fix: None,
                    },
                )
            });
        }
        previous_level = heading.level;
    }

    // Index source lines once; repeatedly scanning every prefix is quadratic
    // for documents containing many headings or block elements.
    let lines = source.split_inclusive('\n').collect::<Vec<_>>();
    let line_starts = line_starts(source);
    let heading_lines = structure
        .headings
        .iter()
        .map(|heading| line_index_at(&line_starts, heading.offset))
        .collect::<HashSet<_>>();

    for span in &structure.fenced_code {
        if !has_blank_lines_around(&lines, &line_starts, *span) {
            push_limited_diagnostic(&mut diagnostics, &mut incomplete, || {
                make_diagnostic(
                    path,
                    source,
                    DiagnosticSpec {
                        offset: span.start,
                        rule_id: "MD031",
                        kind: FindingKind::Convention,
                        severity: Severity::Warning,
                        message: "fenced code blocks should be surrounded by blank lines"
                            .to_owned(),
                        help: Some(
                            "Insert a blank line before and after the fenced code block."
                                .to_owned(),
                        ),
                        fix: blank_line_fix(
                            path,
                            source,
                            &fingerprint,
                            &lines,
                            &line_starts,
                            *span,
                            "Add blank lines around fenced code block",
                        ),
                    },
                )
            });
        }
    }

    for span in &structure.lists {
        let list_span = normalized_list_span(&lines, &line_starts, *span);
        if !has_blank_lines_around(&lines, &line_starts, list_span) {
            push_limited_diagnostic(&mut diagnostics, &mut incomplete, || {
                make_diagnostic(
                    path,
                    source,
                    DiagnosticSpec {
                        offset: span.start,
                        rule_id: "MD032",
                        kind: FindingKind::Convention,
                        severity: Severity::Warning,
                        message: "lists should be surrounded by blank lines".to_owned(),
                        help: Some("Insert a blank line before and after the list.".to_owned()),
                        fix: blank_line_fix(
                            path,
                            source,
                            &fingerprint,
                            &lines,
                            &line_starts,
                            list_span,
                            "Add blank lines around list",
                        ),
                    },
                )
            });
        }
    }
    let mut offset = 0_usize;
    let mut fence: Option<(char, usize)> = None;
    for (index, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        let marker = trimmed.chars().next();
        let marker_count = marker
            .filter(|character| *character == '`' || *character == '~')
            .map(|character| {
                trimmed
                    .chars()
                    .take_while(|item| *item == character)
                    .count()
            })
            .unwrap_or(0);

        if let Some((fence_char, fence_len)) = fence {
            if marker == Some(fence_char) && marker_count >= fence_len {
                fence = None;
            }
            offset += line.len();
            continue;
        }

        if marker_count >= 3 {
            fence = Some((marker.unwrap(), marker_count));
            offset += line.len();
            continue;
        }

        // Indented code blocks are not prose and must not trigger text rules.
        if line.starts_with("    ") || line.starts_with('\t') {
            offset += line.len();
            continue;
        }

        let content = line.strip_suffix('\n').unwrap_or(line);
        let content = content.strip_suffix('\r').unwrap_or(content);
        let trailing_spaces = content.len() - content.trim_end_matches(' ').len();
        if trailing_spaces == 1 || trailing_spaces > 2 {
            push_limited_diagnostic(&mut diagnostics, &mut incomplete, || {
                let preserved_spaces = if trailing_spaces > 2 { 2 } else { 0 };
                let removed_spaces = trailing_spaces - preserved_spaces;
                make_diagnostic(
                    path,
                    source,
                    DiagnosticSpec {
                        offset: offset + content.len() - trailing_spaces,
                        rule_id: "MD009",
                        kind: FindingKind::Convention,
                        severity: Severity::Warning,
                        message: "unexpected trailing spaces".to_owned(),
                        help: Some(
                            "Remove trailing whitespace; exactly two spaces may be used for a Markdown hard line break."
                                .to_owned(),
                        ),
                        fix: Some(Fix {
                            title: "Normalize trailing spaces".to_owned(),
                            safety: FixSafety::SafeAutomatic,
                            path: path.to_path_buf(),
                            source_fingerprint: fingerprint.clone(),
                            edits: vec![TextEdit {
                                start: offset + content.len() - trailing_spaces,
                                end: offset + content.len() - preserved_spaces,
                                expected: " ".repeat(removed_spaces),
                                replacement: String::new(),
                            }],
                        }),
                    },
                )
            });
        }

        for (column_offset, character) in content.char_indices() {
            if character == '\t' {
                push_limited_diagnostic(&mut diagnostics, &mut incomplete, || {
                    make_diagnostic(
                        path,
                        source,
                        DiagnosticSpec {
                            offset: offset + column_offset,
                            rule_id: "MD010",
                            kind: FindingKind::Convention,
                            severity: Severity::Warning,
                            message: "hard tab character found outside a code block".to_owned(),
                            help: Some(
                                "Use spaces instead of tab characters in Markdown prose."
                                    .to_owned(),
                            ),
                            fix: None,
                        },
                    )
                });
            }
        }

        let hash_count = trimmed
            .chars()
            .take_while(|character| *character == '#')
            .count();
        if (1..=6).contains(&hash_count) {
            let heading_offset = offset + line.len() - trimmed.len();
            let after_hashes = trimmed.chars().nth(hash_count);
            if after_hashes.is_some_and(|character| !character.is_whitespace() && character != '#')
            {
                push_limited_diagnostic(&mut diagnostics, &mut incomplete, || {
                    make_diagnostic(
                        path,
                        source,
                        DiagnosticSpec {
                            offset: heading_offset,
                            rule_id: "MD018",
                            kind: FindingKind::Convention,
                            severity: Severity::Warning,
                            message: "missing space after ATX heading marker".to_owned(),
                            help: Some("Add one space after the heading marker.".to_owned()),
                            fix: Some(Fix {
                                title: "Insert space after ATX heading marker".to_owned(),
                                safety: FixSafety::SafeAutomatic,
                                path: path.to_path_buf(),
                                source_fingerprint: fingerprint.clone(),
                                edits: vec![TextEdit {
                                    start: heading_offset + hash_count,
                                    end: heading_offset + hash_count,
                                    expected: String::new(),
                                    replacement: " ".to_owned(),
                                }],
                            }),
                        },
                    )
                });
            } else {
                let spaces_after_hashes = trimmed
                    .chars()
                    .skip(hash_count)
                    .take_while(|character| *character == ' ')
                    .count();
                if spaces_after_hashes > 1 {
                    push_limited_diagnostic(&mut diagnostics, &mut incomplete, || {
                        let redundant_spaces = spaces_after_hashes - 1;
                        make_diagnostic(
                            path,
                            source,
                            DiagnosticSpec {
                                offset: heading_offset,
                                rule_id: "MD019",
                                kind: FindingKind::Convention,
                                severity: Severity::Warning,
                                message: "multiple spaces after ATX heading marker".to_owned(),
                                help: Some(
                                    "Use exactly one space after the heading marker.".to_owned(),
                                ),
                                fix: Some(Fix {
                                    title: "Collapse spaces after ATX heading marker".to_owned(),
                                    safety: FixSafety::SafeAutomatic,
                                    path: path.to_path_buf(),
                                    source_fingerprint: fingerprint.clone(),
                                    edits: vec![TextEdit {
                                        start: heading_offset + hash_count + 1,
                                        end: heading_offset + hash_count + spaces_after_hashes,
                                        expected: " ".repeat(redundant_spaces),
                                        replacement: String::new(),
                                    }],
                                }),
                            },
                        )
                    });
                }
            }
        }

        if heading_lines.contains(&index) {
            let previous_is_blank = index == 0 || lines[index - 1].trim().is_empty();
            let next_is_blank = index + 1 == lines.len() || lines[index + 1].trim().is_empty();
            if !previous_is_blank || !next_is_blank {
                push_limited_diagnostic(&mut diagnostics, &mut incomplete, || {
                    make_diagnostic(
                        path,
                        source,
                        DiagnosticSpec {
                            offset,
                            rule_id: "MD022",
                            kind: FindingKind::Convention,
                            severity: Severity::Warning,
                            message: "heading should be surrounded by blank lines".to_owned(),
                            help: Some(
                                "Insert a blank line before and after the heading.".to_owned(),
                            ),
                            fix: heading_blank_line_fix(
                                path,
                                source,
                                &fingerprint,
                                &lines,
                                &line_starts,
                                index,
                            ),
                        },
                    )
                });
            }
        }

        offset += line.len();
    }

    for image in &structure.images {
        if image.alt.trim().is_empty() {
            push_limited_diagnostic(&mut diagnostics, &mut incomplete, || {
                make_diagnostic(
                    path,
                    source,
                    DiagnosticSpec {
                        offset: image.offset,
                        rule_id: "MD045",
                        kind: FindingKind::RuleViolation,
                        severity: Severity::Warning,
                        message: "image is missing alternative text".to_owned(),
                        help: Some(
                            "Describe the image in the Markdown alt text; use empty alt text only for decorative images."
                                .to_owned(),
                        ),
                        fix: None,
                    },
                )
            });
        }
    }

    let headings = heading_slugs(&structure.headings);

    for link in &structure.links {
        if let Some(message) = validate_local_link(
            path,
            &link.destination,
            &headings,
            workspace,
            &mut incomplete,
            &mut fragment_cache,
        ) {
            push_limited_diagnostic(&mut diagnostics, &mut incomplete, || {
                make_diagnostic(
                    path,
                    source,
                    DiagnosticSpec {
                        offset: link.offset,
                        rule_id: "MD051",
                        kind: FindingKind::Defect,
                        severity: Severity::Warning,
                        message,
                        help: Some(
                            "Correct the relative path or fragment, or remove the broken link."
                                .to_owned(),
                        ),
                        fix: None,
                    },
                )
            });
        }
    }

    if !source.is_empty() && !source.ends_with('\n') {
        push_limited_diagnostic(&mut diagnostics, &mut incomplete, || {
            make_diagnostic(
                path,
                source,
                DiagnosticSpec {
                    offset: source.len(),
                    rule_id: "MD047",
                    kind: FindingKind::Convention,
                    severity: Severity::Warning,
                    message: "file should end with a newline".to_owned(),
                    help: Some("Add a newline at the end of the file.".to_owned()),
                    fix: Some(Fix {
                        title: "Add final newline".to_owned(),
                        safety: FixSafety::SafeAutomatic,
                        path: path.to_path_buf(),
                        source_fingerprint: fingerprint.to_owned(),
                        edits: vec![TextEdit {
                            start: source.len(),
                            end: source.len(),
                            expected: String::new(),
                            replacement: "\n".to_owned(),
                        }],
                    }),
                },
            )
        });
    }

    MarkdownAnalysis {
        diagnostics,
        incomplete,
    }
}

fn parser_safe_source(source: &str) -> Cow<'_, str> {
    let has_unsupported_controls = source
        .bytes()
        .any(|byte| matches!(byte, 0x00..=0x08 | 0x0B..=0x0C | 0x0E..=0x1F | 0x7F));
    if !has_unsupported_controls {
        return Cow::Borrowed(source);
    }

    // Replace C0/DEL controls with one-byte spaces before parsing. Keeping
    // every replacement one byte preserves pulldown-cmark's source offsets,
    // which are later used against the original source for diagnostics/fixes.
    let mut sanitized = String::with_capacity(source.len());
    for character in source.chars() {
        let code = character as u32;
        if matches!(code, 0x00..=0x08 | 0x0B..=0x0C | 0x0E..=0x1F | 0x7F) {
            sanitized.push(' ');
        } else {
            sanitized.push(character);
        }
    }
    Cow::Owned(sanitized)
}

fn parse_structure(source: &str) -> Structure {
    let mut structure = Structure::default();
    let parser_source = parser_safe_source(source);
    let parser = Parser::new_ext(parser_source.as_ref(), Options::all()).into_offset_iter();
    let mut heading: Option<Heading> = None;
    let mut image: Option<Image> = None;
    let mut fenced_code_start = None;
    let mut list_starts: Vec<Option<usize>> = Vec::new();

    for (event, range) in parser {
        match event {
            Event::Start(Tag::Heading { level, .. }) => {
                heading = Some(Heading {
                    level: heading_level(level),
                    offset: range.start,
                    text: String::new(),
                });
            }
            Event::End(TagEnd::Heading(_)) => {
                if let Some(current) = heading.take() {
                    structure.headings.push(current);
                }
            }
            Event::Start(Tag::Image { .. }) => {
                image = Some(Image {
                    offset: range.start,
                    alt: String::new(),
                });
            }
            Event::End(TagEnd::Image) => {
                if let Some(current) = image.take() {
                    structure.images.push(current);
                }
            }
            Event::Start(Tag::Link { dest_url, .. }) => {
                structure.links.push(Link {
                    offset: range.start,
                    destination: dest_url.to_string(),
                });
            }
            Event::Start(Tag::CodeBlock(CodeBlockKind::Fenced(_))) => {
                fenced_code_start = Some(range.start);
            }
            Event::End(TagEnd::CodeBlock) => {
                if let Some(start) = fenced_code_start.take() {
                    structure.fenced_code.push(BlockSpan {
                        start,
                        end: range.end,
                    });
                }
            }
            Event::Start(Tag::List(_)) => {
                let start = if list_starts.is_empty() {
                    Some(range.start)
                } else {
                    None
                };
                list_starts.push(start);
            }
            Event::End(TagEnd::List(_)) => {
                if let Some(Some(start)) = list_starts.pop() {
                    structure.lists.push(BlockSpan {
                        start,
                        end: range.end,
                    });
                }
            }
            Event::Text(text) | Event::Code(text) => {
                if let Some(current) = heading.as_mut() {
                    current.text.push_str(&text);
                }
                if let Some(current) = image.as_mut() {
                    current.alt.push_str(&text);
                }
            }
            _ => {}
        }
    }

    structure
}

fn line_starts(source: &str) -> Vec<usize> {
    let mut starts = vec![0];
    for (offset, byte) in source.bytes().enumerate() {
        if byte == b'\n' && offset + 1 < source.len() {
            starts.push(offset + 1);
        }
    }
    starts
}

fn line_index_at(starts: &[usize], offset: usize) -> usize {
    starts
        .partition_point(|start| *start <= offset)
        .saturating_sub(1)
}

fn make_safe_fix(path: &Path, fingerprint: &str, title: &str, edits: Vec<TextEdit>) -> Option<Fix> {
    if edits.is_empty() {
        return None;
    }
    Some(Fix {
        title: title.to_owned(),
        safety: FixSafety::SafeAutomatic,
        path: path.to_path_buf(),
        source_fingerprint: fingerprint.to_owned(),
        edits,
    })
}

fn source_newline(source: &str) -> &'static str {
    if source.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    }
}

fn normalized_list_span(lines: &[&str], line_starts: &[usize], span: BlockSpan) -> BlockSpan {
    let start_line = line_index_at(line_starts, span.start).min(lines.len() - 1);
    let mut last_content = start_line;
    for (index, line) in lines.iter().enumerate().skip(start_line) {
        let trimmed = line.trim_start();
        if trimmed.is_empty() {
            continue;
        }
        let indentation = line.len() - trimmed.len();
        if is_list_marker_line(trimmed) || indentation >= 2 {
            last_content = index;
        } else {
            break;
        }
    }
    BlockSpan {
        start: span.start,
        end: line_starts[last_content] + lines[last_content].len(),
    }
}

fn is_list_marker_line(line: &str) -> bool {
    let bytes = line.as_bytes();
    if bytes.len() >= 2 && matches!(bytes[0], b'-' | b'+' | b'*') && bytes[1].is_ascii_whitespace()
    {
        return true;
    }
    let digits = bytes
        .iter()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    digits > 0
        && digits + 1 < bytes.len()
        && matches!(bytes[digits], b'.' | b')')
        && bytes[digits + 1].is_ascii_whitespace()
}

fn block_end_line(
    lines: &[&str],
    line_starts: &[usize],
    span: BlockSpan,
    start_line: usize,
) -> usize {
    let mut end_line = line_index_at(line_starts, span.end.saturating_sub(1)).min(lines.len() - 1);
    // pulldown-cmark can include the first byte of the following paragraph in
    // a list end range. Treat that one-byte overrun as belonging to the next
    // block, otherwise the paragraph is mistaken for part of the list.
    if end_line > start_line && span.end.saturating_sub(line_starts[end_line]) <= 1 {
        end_line -= 1;
    }
    end_line
}

fn blank_line_fix(
    path: &Path,
    source: &str,
    fingerprint: &str,
    lines: &[&str],
    line_starts: &[usize],
    span: BlockSpan,
    title: &str,
) -> Option<Fix> {
    if lines.is_empty() {
        return None;
    }
    let start_line = line_index_at(line_starts, span.start).min(lines.len() - 1);
    let end_line = block_end_line(lines, line_starts, span, start_line);
    let first_content = (start_line..=end_line).find(|index| !lines[*index].trim().is_empty())?;
    let last_content = (start_line..=end_line)
        .rev()
        .find(|index| !lines[*index].trim().is_empty())?;
    let newline = source_newline(source);
    let mut edits = Vec::new();

    if first_content > 0 && !lines[first_content - 1].trim().is_empty() {
        let start = line_starts[first_content];
        edits.push(TextEdit {
            start,
            end: start,
            expected: String::new(),
            replacement: newline.to_owned(),
        });
    }
    if last_content + 1 < lines.len() && !lines[last_content + 1].trim().is_empty() {
        let end = line_starts[last_content] + lines[last_content].len();
        edits.push(TextEdit {
            start: end,
            end,
            expected: String::new(),
            replacement: newline.to_owned(),
        });
    }

    make_safe_fix(path, fingerprint, title, edits)
}

fn heading_blank_line_fix(
    path: &Path,
    source: &str,
    fingerprint: &str,
    lines: &[&str],
    line_starts: &[usize],
    index: usize,
) -> Option<Fix> {
    let newline = source_newline(source);
    let mut edits = Vec::new();
    if index > 0 && !lines[index - 1].trim().is_empty() {
        let start = line_starts[index];
        edits.push(TextEdit {
            start,
            end: start,
            expected: String::new(),
            replacement: newline.to_owned(),
        });
    }
    if index + 1 < lines.len() && !lines[index + 1].trim().is_empty() {
        let end = line_starts[index] + lines[index].len();
        edits.push(TextEdit {
            start: end,
            end,
            expected: String::new(),
            replacement: newline.to_owned(),
        });
    }
    make_safe_fix(path, fingerprint, "Add blank lines around heading", edits)
}

fn has_blank_lines_around(lines: &[&str], line_starts: &[usize], span: BlockSpan) -> bool {
    if lines.is_empty() {
        return true;
    }
    let start_line = line_index_at(line_starts, span.start).min(lines.len() - 1);
    let end_line = block_end_line(lines, line_starts, span, start_line);
    let Some(block_lines) = lines.get(start_line..=end_line) else {
        return true;
    };
    let Some(first_offset) = block_lines.iter().position(|line| !line.trim().is_empty()) else {
        return true;
    };
    let Some(last_offset) = block_lines.iter().rposition(|line| !line.trim().is_empty()) else {
        return true;
    };
    let first_content = start_line + first_offset;
    let last_content = start_line + last_offset;
    let blank_before = first_content == 0 || lines[first_content - 1].trim().is_empty();
    let blank_after = last_content + 1 >= lines.len() || lines[last_content + 1].trim().is_empty();
    blank_before && blank_after
}

fn heading_level(level: HeadingLevel) -> u8 {
    match level {
        HeadingLevel::H1 => 1,
        HeadingLevel::H2 => 2,
        HeadingLevel::H3 => 3,
        HeadingLevel::H4 => 4,
        HeadingLevel::H5 => 5,
        HeadingLevel::H6 => 6,
    }
}

fn validate_local_link(
    path: &Path,
    destination: &str,
    current_headings: &[String],
    workspace: &Workspace,
    incomplete: &mut Vec<String>,
    fragment_cache: &mut BTreeMap<PathBuf, Option<Vec<String>>>,
) -> Option<String> {
    if destination.starts_with("//") || has_uri_scheme(destination) {
        return None;
    }

    let mut parts = destination.splitn(2, '#');
    let raw_path = parts
        .next()
        .unwrap_or_default()
        .split('?')
        .next()
        .unwrap_or_default();
    let fragment = parts.next();
    let target = if raw_path.is_empty() {
        path.to_path_buf()
    } else {
        let candidate = path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(raw_path);
        let candidate_exists = match workspace.exists(&candidate) {
            Ok(exists) => exists,
            Err(error) => {
                incomplete.push(format!(
                    "could not inspect local link target {}: {error}",
                    candidate.display()
                ));
                false
            }
        };
        if candidate_exists {
            let candidate_is_dir = match workspace.is_dir(&candidate) {
                Ok(is_dir) => is_dir,
                Err(error) => {
                    incomplete.push(format!(
                        "could not inspect local link target {}: {error}",
                        candidate.display()
                    ));
                    false
                }
            };
            if candidate_is_dir {
                candidate.join("README.md")
            } else {
                candidate
            }
        } else if candidate.extension().is_none() {
            let markdown_candidate = candidate.with_extension("md");
            let markdown_candidate_exists = match workspace.exists(&markdown_candidate) {
                Ok(exists) => exists,
                Err(error) => {
                    incomplete.push(format!(
                        "could not inspect local link target {}: {error}",
                        markdown_candidate.display()
                    ));
                    false
                }
            };
            if markdown_candidate_exists {
                markdown_candidate
            } else {
                candidate
            }
        } else {
            candidate
        }
    };

    if !workspace.contains_path(&target) {
        return Some(format!(
            "local link target escapes the analysis root: {raw_path}"
        ));
    }
    if workspace.is_symlink(&target).unwrap_or(false) {
        return Some(format!(
            "local link target may escape the analysis root through a symbolic link: {raw_path}"
        ));
    }
    match workspace.exists(&target) {
        Ok(true) => {}
        Ok(false) => return Some(format!("local link target does not exist: {raw_path}")),
        Err(error) => {
            incomplete.push(format!(
                "could not inspect local link target {}: {error}",
                target.display()
            ));
            return Some(format!(
                "local link target could not be inspected: {raw_path}"
            ));
        }
    }

    if let Some(fragment) = fragment {
        if fragment.is_empty() || !is_markdown(&target) {
            return None;
        }
        if target == path {
            let expected = fragment.trim_start_matches('#');
            if !current_headings.iter().any(|heading| heading == expected) {
                return Some(format!("local link fragment does not exist: #{expected}"));
            }
            return None;
        }

        if !fragment_cache.contains_key(&target) {
            let headings = match workspace.read_to_string(&target) {
                Ok(text) => Some(heading_slugs(&parse_structure(&text).headings)),
                Err(error)
                    if error.kind() == std::io::ErrorKind::InvalidData
                        && error.to_string().contains("analysis limit") =>
                {
                    incomplete.push(format!(
                        "fragment target exceeds the {} MiB analysis limit: {}",
                        MAX_SOURCE_FILE_BYTES / (1024 * 1024),
                        target.display()
                    ));
                    None
                }
                Err(error) => {
                    incomplete.push(format!(
                        "could not validate fragment in {}: {error}",
                        target.display()
                    ));
                    None
                }
            };
            fragment_cache.insert(target.clone(), headings);
        }
        let headings = fragment_cache.get(&target).and_then(Option::as_ref)?;
        let expected = fragment.trim_start_matches('#');
        if !headings.iter().any(|heading| heading == expected) {
            return Some(format!("local link fragment does not exist: #{expected}"));
        }
    }

    None
}

fn has_uri_scheme(destination: &str) -> bool {
    let Some((scheme, _)) = destination.split_once(':') else {
        return false;
    };
    let mut characters = scheme.chars();
    matches!(characters.next(), Some(first) if first.is_ascii_alphabetic())
        && characters.all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '+' | '.' | '-')
        })
}

fn is_markdown(path: &Path) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| {
            extension.eq_ignore_ascii_case("md") || extension.eq_ignore_ascii_case("markdown")
        })
}

fn heading_slugs(headings: &[Heading]) -> Vec<String> {
    let mut used = HashSet::new();
    let mut next_suffix = BTreeMap::<String, usize>::new();

    headings
        .iter()
        .map(|heading| {
            let base = slug(&heading.text);
            let mut suffix = *next_suffix.get(&base).unwrap_or(&1);
            let mut candidate = if suffix == 1 {
                base.clone()
            } else {
                format!("{base}-{}", suffix - 1)
            };

            while !used.insert(candidate.clone()) {
                candidate = format!("{base}-{suffix}");
                suffix += 1;
            }

            next_suffix.insert(base, suffix);
            candidate
        })
        .collect()
}

fn slug(value: &str) -> String {
    let mut result = String::new();
    let mut pending_dash = false;
    for character in value.chars().flat_map(char::to_lowercase) {
        if character.is_alphanumeric() {
            if pending_dash && !result.is_empty() {
                result.push('-');
            }
            pending_dash = false;
            result.push(character);
        } else {
            pending_dash = true;
        }
    }
    result
}

fn make_diagnostic(path: &Path, source: &str, spec: DiagnosticSpec) -> Diagnostic {
    let safe_offset = spec.offset.min(source.len());
    let prefix = &source[..safe_offset];
    let line = prefix.bytes().filter(|byte| *byte == b'\n').count() + 1;
    let column = prefix
        .rsplit('\n')
        .next()
        .unwrap_or_default()
        .chars()
        .count()
        + 1;

    Diagnostic {
        analyzer: "markdown".to_owned(),
        rule_id: spec.rule_id.to_owned(),
        kind: spec.kind,
        severity: spec.severity,
        message: spec.message,
        path: Some(path.to_path_buf()),
        line: Some(line),
        column: Some(column),
        help: spec.help,
        fix: spec.fix,
    }
}
