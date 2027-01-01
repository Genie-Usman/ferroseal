//! Static guards for the bundled UI assets (`ui/app.js`, `ui/index.html`).
//!
//! There is no bundler, transpiler, type checker or lint step in this workspace:
//! Tauri serves `ui/app.js` verbatim. A stale identifier therefore survives every
//! build and only fails at runtime — and it fails *quietly*. `handleFileSelected`
//! wraps its whole body in `try/catch`, so a `ReferenceError` inside it degrades
//! into a single toast:
//!
//! ```text
//! Failed to read file: ReferenceError: updateEncryptButtonState is not defined
//! ```
//!
//! while the file card stays hidden and no IPC error is logged. From the outside
//! that is indistinguishable from broken drag & drop, which is exactly how three
//! calls to helpers deleted during a UI refactor went unnoticed.
//!
//! These tests parse `app.js` well enough to catch that class of bug: calls to
//! functions that do not exist, DOM lookups for ids that are not in the HTML, and
//! removal of the drag-drop / progress event wiring.

use std::collections::HashSet;
use std::path::PathBuf;

fn ui_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("src-tauri must have a parent directory")
        .join("ui")
}

fn read_ui(file: &str) -> String {
    let path = ui_dir().join(file);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()))
}

fn is_ident_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_' || c == '$'
}

fn is_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '$'
}

/// Reads the identifier starting at `i`, returning it with the index just past it.
fn ident_at(chars: &[char], i: usize) -> Option<(String, usize)> {
    if i >= chars.len() || !is_ident_start(chars[i]) {
        return None;
    }
    let mut end = i;
    while end < chars.len() && is_ident_char(chars[end]) {
        end += 1;
    }
    Some((chars[i..end].iter().collect(), end))
}

fn skip_ws(chars: &[char], mut i: usize) -> usize {
    while i < chars.len() && chars[i].is_whitespace() {
        i += 1;
    }
    i
}

/// Blanks a run of characters, keeping newlines so line numbers survive.
fn blank(out: &mut String, chars: &[char], from: usize, to: usize) {
    for &c in &chars[from..to] {
        out.push(if c == '\n' { '\n' } else { ' ' });
    }
}

/// Nesting context for [`strip_comments_and_strings`].
enum Ctx {
    /// `depth` tracks braces so the closing `}` of a `${...}` is recognised.
    Code {
        depth: usize,
    },
    Template,
}

/// Blanks out comments, string literals and regex literals while preserving
/// newlines (so line numbers stay usable) and the code inside template
/// substitutions (`${...}`), which is real code and can contain calls.
///
/// Regex literals need their own state: `app.js` contains
/// `replace(/^["']|["']$/g, '')`, whose quote characters would otherwise open a
/// string literal and swallow the rest of the file — hiding every later function
/// declaration and producing a page of bogus failures.
///
/// Without stripping, every `'Executable (*.exe)'` style dialog-filter label also
/// looks like a call to an undefined `Executable`.
fn strip_comments_and_strings(src: &str) -> String {
    let chars: Vec<char> = src.chars().collect();
    let mut out = String::with_capacity(src.len());
    let mut stack = vec![Ctx::Code { depth: 0 }];
    // Last significant code character emitted; decides whether `/` starts a regex
    // literal or is a division operator.
    let mut last_sig: Option<char> = None;
    let mut i = 0;

    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        // Read before the `last_mut()` borrow below; used to tell a `${...}`
        // terminator apart from an ordinary closing brace.
        let stack_len = stack.len();

        match stack.last_mut().expect("context stack is never empty") {
            Ctx::Code { depth } => {
                if c == '/' && next == Some('/') {
                    let start = i;
                    while i < chars.len() && chars[i] != '\n' {
                        i += 1;
                    }
                    blank(&mut out, &chars, start, i);
                } else if c == '/' && next == Some('*') {
                    let start = i;
                    i += 2;
                    while i < chars.len() && !(chars[i] == '*' && chars.get(i + 1) == Some(&'/')) {
                        i += 1;
                    }
                    i = (i + 2).min(chars.len());
                    blank(&mut out, &chars, start, i);
                } else if c == '/' && starts_regex(last_sig) {
                    let start = i;
                    i += 1;
                    let mut in_class = false;
                    while i < chars.len() {
                        match chars[i] {
                            '\\' => i += 1,
                            '[' => in_class = true,
                            ']' => in_class = false,
                            '/' if !in_class => break,
                            '\n' => break,
                            _ => {}
                        }
                        i += 1;
                    }
                    i = (i + 1).min(chars.len()); // closing `/`
                    while i < chars.len() && chars[i].is_ascii_alphabetic() {
                        i += 1; // flags
                    }
                    blank(&mut out, &chars, start, i);
                    last_sig = Some('x'); // a value, so a following `/` is division
                } else if c == '\'' || c == '"' {
                    let quote = c;
                    let start = i;
                    i += 1;
                    while i < chars.len() && chars[i] != quote {
                        i += if chars[i] == '\\' { 2 } else { 1 };
                    }
                    i = (i + 1).min(chars.len());
                    blank(&mut out, &chars, start, i);
                    last_sig = Some('x');
                } else if c == '`' {
                    stack.push(Ctx::Template);
                    out.push(' ');
                    i += 1;
                } else if c == '{' {
                    *depth += 1;
                    out.push(c);
                    last_sig = Some(c);
                    i += 1;
                } else if c == '}' {
                    if *depth == 0 && stack_len > 1 {
                        stack.pop(); // closes a `${` substitution
                        out.push(' ');
                        last_sig = Some('x');
                    } else {
                        *depth = depth.saturating_sub(1);
                        out.push(c);
                        last_sig = Some(c);
                    }
                    i += 1;
                } else {
                    out.push(c);
                    if !c.is_whitespace() {
                        last_sig = Some(c);
                    }
                    i += 1;
                }
            }
            Ctx::Template => {
                if c == '\\' {
                    out.push_str("  ");
                    i += 2;
                } else if c == '`' {
                    stack.pop();
                    out.push(' ');
                    last_sig = Some('x');
                    i += 1;
                } else if c == '$' && next == Some('{') {
                    stack.push(Ctx::Code { depth: 0 });
                    out.push_str("  ");
                    last_sig = None;
                    i += 2;
                } else {
                    out.push(if c == '\n' { '\n' } else { ' ' });
                    i += 1;
                }
            }
        }
    }

    out
}

/// A `/` opens a regex literal only where a value may start; after a value
/// (identifier, literal, `)`, `]`) it is division.
fn starts_regex(last_sig: Option<char>) -> bool {
    match last_sig {
        None => true,
        Some(c) => "(,=:[!&|?{};+-*%~^<>".contains(c),
    }
}

fn matching_paren(chars: &[char], open: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (i, &c) in chars.iter().enumerate().skip(open) {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

fn matching_paren_back(chars: &[char], close: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut i = close;
    loop {
        match chars[i] {
            ')' => depth += 1,
            '(' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        if i == 0 {
            return None;
        }
        i -= 1;
    }
}

/// Names that are in scope without being declared in `app.js`.
const AMBIENT: &[&str] = &[
    // statement keywords that can be followed by `(`
    "if",
    "for",
    "while",
    "switch",
    "catch",
    "return",
    "typeof",
    "await",
    "new",
    "delete",
    "void",
    "do",
    "else",
    "try",
    "function",
    "async",
    "yield",
    "in",
    "of",
    "case",
    // host & standard library
    "Array",
    "Boolean",
    "Date",
    "Error",
    "JSON",
    "Math",
    "Number",
    "Object",
    "Promise",
    "RegExp",
    "Set",
    "Map",
    "String",
    "Symbol",
    "clearInterval",
    "clearTimeout",
    "console",
    "document",
    "isFinite",
    "isNaN",
    "navigator",
    "parseFloat",
    "parseInt",
    "queueMicrotask",
    "setInterval",
    "setTimeout",
    "structuredClone",
    "window",
];

/// Collects every identifier inside the parenthesised run `open..close`.
fn collect_params(defined: &mut HashSet<String>, chars: &[char], open: usize, close: usize) {
    let mut j = open + 1;
    while j < close {
        if let Some((name, end)) = ident_at(chars, j) {
            defined.insert(name);
            j = end;
        } else {
            j += 1;
        }
    }
}

/// Every name `app.js` brings into scope itself: declarations, assignments to
/// `window.*`, and function / arrow / catch parameters.
fn collect_defined(code: &str) -> HashSet<String> {
    let chars: Vec<char> = code.chars().collect();
    let mut defined: HashSet<String> = AMBIENT.iter().map(|s| s.to_string()).collect();

    let mut i = 0;
    while i < chars.len() {
        let Some((word, after)) = ident_at(&chars, i) else {
            i += 1;
            continue;
        };

        match word.as_str() {
            // `function name(a, b)`, `function (a, b)`, `catch (e)`
            "function" | "catch" => {
                let mut j = skip_ws(&chars, after);
                if let Some((name, end)) = ident_at(&chars, j) {
                    if word == "function" {
                        defined.insert(name);
                    }
                    j = skip_ws(&chars, end);
                }
                if chars.get(j) == Some(&'(') {
                    if let Some(close) = matching_paren(&chars, j) {
                        collect_params(&mut defined, &chars, j, close);
                    }
                }
            }
            "const" | "let" | "var" => {
                let j = skip_ws(&chars, after);
                if let Some((name, _)) = ident_at(&chars, j) {
                    defined.insert(name);
                } else if chars.get(j) == Some(&'{') || chars.get(j) == Some(&'[') {
                    // destructuring: every bound name counts as defined
                    let closer = if chars[j] == '{' { '}' } else { ']' };
                    let mut k = j + 1;
                    while k < chars.len() && chars[k] != closer {
                        if let Some((name, end)) = ident_at(&chars, k) {
                            defined.insert(name);
                            k = end;
                        } else {
                            k += 1;
                        }
                    }
                }
            }
            // `window.name = ...` publishes a global for inline HTML handlers
            "window" => {
                let j = skip_ws(&chars, after);
                if chars.get(j) == Some(&'.') {
                    if let Some((name, end)) = ident_at(&chars, j + 1) {
                        let k = skip_ws(&chars, end);
                        if chars.get(k) == Some(&'=') && chars.get(k + 1) != Some(&'=') {
                            defined.insert(name);
                        }
                    }
                }
            }
            _ => {}
        }

        i = after;
    }

    // Arrow-function parameters: `(a, b) => ...` and `a => ...`
    let mut i = 0;
    while i + 1 < chars.len() {
        if chars[i] == '=' && chars[i + 1] == '>' {
            let mut j = i;
            while j > 0 && chars[j - 1].is_whitespace() {
                j -= 1;
            }
            if j > 0 && chars[j - 1] == ')' {
                if let Some(open) = matching_paren_back(&chars, j - 1) {
                    collect_params(&mut defined, &chars, open, j - 1);
                }
            } else {
                let mut start = j;
                while start > 0 && is_ident_char(chars[start - 1]) {
                    start -= 1;
                }
                if let Some((name, _)) = ident_at(&chars, start) {
                    defined.insert(name);
                }
            }
            i += 2;
        } else {
            i += 1;
        }
    }

    defined
}

/// Call sites of the form `name(`, excluding property calls (`obj.name(`), which
/// resolve dynamically rather than lexically.
fn bare_calls(code: &str) -> Vec<(String, usize)> {
    let chars: Vec<char> = code.chars().collect();
    let mut calls = Vec::new();
    let mut line = 1usize;
    let mut i = 0;

    while i < chars.len() {
        if chars[i] == '\n' {
            line += 1;
            i += 1;
            continue;
        }
        let Some((name, end)) = ident_at(&chars, i) else {
            i += 1;
            continue;
        };

        let mut before = i;
        let is_property = loop {
            if before == 0 {
                break false;
            }
            before -= 1;
            if !chars[before].is_whitespace() {
                break chars[before] == '.';
            }
        };

        if !is_property && chars.get(skip_ws(&chars, end)) == Some(&'(') {
            calls.push((name, line));
        }
        i = end;
    }

    calls
}

#[test]
fn test_app_js_calls_only_functions_that_exist() {
    let source = read_ui("app.js");
    let code = strip_comments_and_strings(&source);
    let defined = collect_defined(&code);

    let unresolved: Vec<String> = bare_calls(&code)
        .into_iter()
        .filter(|(name, _)| !defined.contains(name))
        .map(|(name, line)| format!("{name}() at app.js:{line}"))
        .collect();

    assert!(
        unresolved.is_empty(),
        "app.js calls functions that are never defined, which throws a ReferenceError \
         at runtime — silently, when the call sits inside a try/catch:\n  {}",
        unresolved.join("\n  ")
    );
}

#[test]
fn test_get_element_by_id_targets_exist_in_html() {
    let js = read_ui("app.js");
    let html = read_ui("index.html");

    let html_ids: HashSet<&str> = html
        .match_indices("id=\"")
        .filter_map(|(idx, m)| {
            let rest = &html[idx + m.len()..];
            rest.find('"').map(|end| &rest[..end])
        })
        .collect();

    let mut missing: Vec<&str> = js
        .match_indices("getElementById('")
        .filter_map(|(idx, m)| {
            let rest = &js[idx + m.len()..];
            rest.find('\'').map(|end| &rest[..end])
        })
        .filter(|id| !html_ids.contains(id))
        .collect();
    missing.sort_unstable();
    missing.dedup();

    assert!(
        missing.is_empty(),
        "app.js looks up ids index.html does not define, so they resolve to `null` \
         and every use throws or silently no-ops: {missing:?}"
    );
}

#[test]
fn test_elements_map_lookups_are_declared() {
    let source = read_ui("app.js");
    let code = strip_comments_and_strings(&source);

    let start = code
        .find("const elements = {")
        .expect("app.js must declare the `elements` DOM reference map");
    let block_len = code[start..]
        .find("};")
        .expect("unterminated `elements` map in app.js");
    let block = &code[start..start + block_len];

    let keys: HashSet<&str> = block
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            let name = trimmed.split(':').next()?.trim();
            (trimmed.contains(':')
                && !name.is_empty()
                && name.starts_with(is_ident_start)
                && name.chars().all(is_ident_char))
            .then_some(name)
        })
        .collect();

    let mut missing: Vec<&str> = code
        .match_indices("elements.")
        .filter_map(|(idx, m)| {
            let rest = &code[idx + m.len()..];
            let end = rest.find(|c: char| !is_ident_char(c)).unwrap_or(rest.len());
            (end > 0).then(|| &rest[..end])
        })
        .filter(|name| !keys.contains(name))
        .collect();
    missing.sort_unstable();
    missing.dedup();

    assert!(
        missing.is_empty(),
        "app.js reads `elements.X` for keys the map never sets, yielding `undefined`: {missing:?}"
    );
}

#[test]
fn test_inline_html_handlers_are_published_on_window() {
    let js = read_ui("app.js");
    let html = read_ui("index.html");

    let mut missing: Vec<String> = Vec::new();
    for (idx, m) in html.match_indices("window.") {
        let rest = &html[idx + m.len()..];
        let end = rest.find(|c: char| !is_ident_char(c)).unwrap_or(rest.len());
        if end == 0 || !rest[end..].starts_with('(') {
            continue;
        }
        let name = &rest[..end];
        if !js.contains(&format!("window.{name} =")) {
            missing.push(name.to_string());
        }
    }
    missing.sort();
    missing.dedup();

    assert!(
        missing.is_empty(),
        "index.html has inline handlers calling globals app.js never assigns: {missing:?}"
    );
}

#[test]
fn test_drag_drop_and_progress_wiring_is_present() {
    let js = read_ui("app.js");

    // The native drag path is the only source of real filesystem paths on Windows:
    // WebView2 exposes no `File.path`, so an HTML5 `drop` handler cannot replace it.
    for required in [
        "onDragDropEvent",
        "getCurrentWebview",
        "tauri://drag-drop",
        "tauri://drag-enter",
        "tauri://drag-leave",
        "file-drop",
    ] {
        assert!(
            js.contains(required),
            "app.js no longer references `{required}`; native drag & drop would stop \
             delivering dropped paths to the UI"
        );
    }

    assert!(
        js.contains("progress-event"),
        "app.js must keep listening for `progress-event`; without it the modal \
         progress bar stays at 0% for the whole job"
    );
}
