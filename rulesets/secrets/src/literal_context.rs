//! Where a string literal sits and which parts of it are literal text —
//! the context the secrets rules need to tell a hard-coded value from code
//! that merely lives inside quotes: interpolated expressions in f-strings,
//! template literals and string templates, regex patterns passed to a regex
//! API, and the static message text around an interpolated identifier.

use std::collections::HashSet;

use vord_ast::{AstNode, LanguageIdentifier, NodeKind};

fn other_kind(node: &AstNode) -> Option<&str> {
    match node.kind() {
        NodeKind::Other(k) => Some(k.as_ref()),
        _ => None,
    }
}

/// Grammar node kinds for a piece of code embedded in a string —
/// Python/C#/Kotlin `interpolation`, TS/JS `template_substitution`.
const INTERPOLATION_KINDS: &[&str] = &[
    "interpolation",
    "template_substitution",
    "interpolated_expression",
    "interpolated_identifier",
];

/// Grammar node kinds holding the literal (non-code) text of a string.
const STRING_CONTENT_KINDS: &[&str] = &["string_content", "string_fragment", "escape_sequence"];

/// The literal text runs of an interpolated string — f-string, template
/// literal, Kotlin/Gradle string template — split at every embedded
/// expression, or `None` when `literal` has no interpolation at all.
///
/// Scoring the whole node text of `f"{record['name']}:{record['line']}"`
/// or `` `${Date.now()}-${n.toString(16)}` `` measures the entropy of the
/// *code* inside the braces (dots, parens, camelCase), which reads as a
/// random token although no literal character of it is. Only the runs
/// between substitutions can hold a hard-coded secret, so only they are
/// scored. Kotlin's simple `$name` template has no node of its own in this
/// grammar (it parses as a lone `$` content node followed by the name), so
/// that shape is recognized here too.
pub(crate) fn interpolated_fragments(literal: &AstNode) -> Option<Vec<String>> {
    let children = literal.children();
    let is_interp = |n: &AstNode| other_kind(n).is_some_and(|k| INTERPOLATION_KINDS.contains(&k));
    let has_simple_template = children
        .iter()
        .any(|n| other_kind(n) == Some("string_content") && n.text() == "$");
    if !children.iter().any(is_interp) && !has_simple_template {
        return None;
    }
    let mut fragments = Vec::new();
    let mut current = String::new();
    let mut skip_identifier = false;
    for child in children {
        if is_interp(child) {
            fragments.push(std::mem::take(&mut current));
            continue;
        }
        let Some(kind) = other_kind(child) else { continue };
        if !STRING_CONTENT_KINDS.contains(&kind) {
            continue;
        }
        let mut text = child.text();
        if kind == "string_content" && text == "$" {
            fragments.push(std::mem::take(&mut current));
            skip_identifier = true;
            continue;
        }
        if std::mem::take(&mut skip_identifier) {
            let end = text
                .find(|c: char| !(c.is_alphanumeric() || c == '_'))
                .unwrap_or(text.len());
            text = &text[end..];
        }
        current.push_str(text);
    }
    fragments.push(current);
    Some(fragments)
}

/// Path segments of a callee: `re.compile` → `[re, compile]`,
/// `Regex::new` → `[Regex, new]`.
fn callee_segments(callee: &str) -> Vec<&str> {
    callee.split(['.', ':']).filter(|s| !s.is_empty()).collect()
}

/// Whether `callee` builds or applies a regular expression, so its first
/// argument is a pattern rather than a value: Python `re.compile`/`re.match`/
/// ..., JS `RegExp`, Rust `Regex::new`, Java `Pattern.compile`, Go
/// `regexp.MustCompile`.
fn is_regex_callee(callee: &str) -> bool {
    const PY_RE_FUNCS: &[&str] = &[
        "compile", "match", "search", "fullmatch", "findall", "finditer", "sub", "subn", "split",
    ];
    let segments = callee_segments(callee);
    let Some(last) = segments.last() else { return false };
    let module = segments.len().checked_sub(2).map(|i| segments[i]);
    matches!(*last, "RegExp" | "Regex")
        || (matches!(module, Some("re" | "regex")) && PY_RE_FUNCS.contains(last))
        || (module == Some("Regex") && *last == "new")
        || (module == Some("Pattern") && *last == "compile")
        || (module == Some("regexp") && matches!(*last, "Compile" | "MustCompile"))
}

/// Collects the start positions of string literals that are regular
/// expression patterns by position — the first argument of a regex
/// constructor/function ([`is_regex_callee`]) or the value of a
/// `pattern=`/`regex=` keyword argument (Pydantic `Field(pattern=...)`).
/// A pattern like `[A-Z][A-Z0-9_]{1,30}` scores as high entropy without
/// any of the `\s`/`\d` escapes `looks_like_regex_pattern` keys on.
pub(crate) fn collect_regex_pattern_literals(ast: &AstNode) -> HashSet<(u32, u32)> {
    let mut out = HashSet::new();
    let mut mark = |node: &AstNode| {
        if let Some(lit) = node.descendants().find(|n| *n.kind() == NodeKind::StringLiteral) {
            let span = lit.span();
            out.insert((span.start_line, span.start_col));
        }
    };
    for node in ast.descendants() {
        match node.kind() {
            NodeKind::Call => {
                if let [callee, args, ..] = node.children()
                    && is_regex_callee(callee.text())
                    && let Some(first) = args.children().first()
                {
                    mark(first);
                }
            }
            NodeKind::Other(k) if k.as_ref() == "keyword_argument" => {
                if let [name, value, ..] = node.children()
                    && matches!(name.text(), "pattern" | "regex")
                    && *value.kind() == NodeKind::StringLiteral
                {
                    mark(value);
                }
            }
            _ => {}
        }
    }
    out
}

/// `text` with the static content of every string literal blanked out,
/// keeping only code: what lies outside quotes plus the expressions
/// interpolated into a string — JS/TS `${...}`, Python `f"{...}"`, C#
/// `$"{...}"`, Rust format strings' `{name}`, `${...}` in double-quoted
/// strings (Kotlin, Groovy, shell). `"Missing authentication token"`
/// mentions a credential word without carrying any credential value; only
/// an identifier that reaches the message can leak one. Line-based, so an
/// unterminated string runs to the end of `text`.
pub(crate) fn code_without_string_text(text: &str, language: &LanguageIdentifier) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let is_quote = c == '"' || c == '`' || (c == '\'' && !language.is_rust());
        if is_quote {
            // Up to two prefix characters: `f"`, `rf"`, `$"`, `$@"`.
            let prefix = chars[i.saturating_sub(2)..i].iter().collect::<String>().to_lowercase();
            let braces = language.is_rust() || prefix.contains(['f', '$']);
            i = skip_string_body(&chars, i + 1, c, braces, &mut out);
        } else {
            out.push(c);
            i += 1;
        }
    }
    out
}

/// Walks a string body from `i` to past its closing `quote`, copying only
/// interpolated expressions into `out`; returns the index after the string.
fn skip_string_body(chars: &[char], mut i: usize, quote: char, braces: bool, out: &mut String) -> usize {
    out.push(' ');
    while i < chars.len() && chars[i] != quote {
        let next = chars.get(i + 1).copied();
        let dollar_brace = chars[i] == '$' && next == Some('{') && quote != '\'';
        let brace = braces && chars[i] == '{' && next != Some('{');
        i += match chars[i] {
            '\\' => 2,
            '{' if next == Some('{') => 2,
            _ if dollar_brace || brace => copy_braced(chars, i, out),
            _ => 1,
        };
    }
    out.push(' ');
    i + 1
}

/// Copies a balanced `{...}` / `${...}` expression starting at `start` into
/// `out`, returning how many characters it spans.
fn copy_braced(chars: &[char], start: usize, out: &mut String) -> usize {
    let mut depth = 0;
    for (offset, &c) in chars[start..].iter().enumerate() {
        out.push(c);
        match c {
            '{' => depth += 1,
            '}' if depth <= 1 => {
                out.push(' ');
                return offset + 1;
            }
            '}' => depth -= 1,
            _ => {}
        }
    }
    chars.len() - start
}
