//! Flags exception/error construction and re-raising that mentions a
//! credential-named identifier — the classic "include the token in the
//! error message for debuggability" mistake, which then surfaces the
//! secret in stack traces, crash reporters and error-tracking dashboards.

use regex::Regex;
use std::sync::LazyLock;
use vord_ast::{AstNode, LanguageIdentifier, NodeKind, SourceFile, Span};
use vord_rules_engine::{Finding, IssueType, Rule, RuleId, RuleMetadata, Severity};

use crate::literal_context::code_without_string_text;

/// Exception/error construction and re-raising markers across common
/// languages: `throw`, `raise`, `Exception(`, `Error(`, `panic!`, `.unwrap()`.
static EXCEPTION_MARKER: LazyLock<Regex> = LazyLock::new(|| {
    // No leading `\b` on the whole alternation: it would sit right before
    // the literal `.` in `\.unwrap\(`/`\.expect\(`, and `\b` can only hold
    // there when the character right before the `.` is a word character —
    // never true for the extremely common chained-call shape
    // `some_call().unwrap()`, where a `)` (non-word) precedes the `.` and
    // silently defeated the match. Each alternative that needs a boundary
    // (`throw`, `raise`) still carries its own trailing `\b`.
    Regex::new(
        r"(?i)(throw\b|raise\b|panic!|\.unwrap\(|\.expect\(|new\s+\w*(Exception|Error)\s*\(|\w*(Exception|Error)\s*\()",
    )
    .expect("valid regex")
});

/// Identifiers in code (never the static text of a string literal).
static IDENTIFIER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[A-Za-z_][A-Za-z0-9_]*").expect("valid regex"));

/// Whether `ident` names a credential value: its head noun — the last
/// snake_case/camelCase word — is a credential word (`token`, `apiToken`,
/// `DB_PASSWORD`, `api_key`, `privateKey`). An identifier that only
/// *starts* with one (`token_provider`, `secretsConfig`) names something
/// else, so `token_provider.expect(...)` is not a leak.
fn is_credential_identifier(ident: &str) -> bool {
    const HEAD_WORDS: &[&str] = &["password", "passwd", "pwd", "token", "secret", "credential", "apikey"];
    let mut words: Vec<String> = Vec::new();
    for part in ident.split('_').filter(|p| !p.is_empty()) {
        let mut word = String::new();
        let mut prev_lower = false;
        for c in part.chars() {
            if c.is_ascii_uppercase() && prev_lower {
                words.push(std::mem::take(&mut word));
            }
            prev_lower = c.is_ascii_lowercase() || c.is_ascii_digit();
            word.push(c.to_ascii_lowercase());
        }
        words.push(word);
    }
    match words.as_slice() {
        [.., prev, last] if matches!((prev.as_str(), last.as_str()), ("api" | "private", "key")) => true,
        [.., last] => HEAD_WORDS.contains(&last.as_str()),
        [] => false,
    }
}

/// Comment lines, and rule/regex *definition* lines —
/// `RuleId::new("...secret...")`, `Regex::new(r"...token...").expect("valid
/// regex")` — which routinely combine `.expect(`/`.unwrap()` with a
/// credential keyword that's part of a rule id or detection pattern, not a
/// value ending up in a real panic/error message. Same self-referential
/// blind spot `owasp:weak-crypto` guards against for its own pattern-list
/// source.
fn is_skippable_line(line: &str) -> bool {
    let trimmed = line.trim_start();
    trimmed.starts_with("//")
        || trimmed.starts_with('#')
        || trimmed.starts_with('*')
        || line.contains("RuleId::new")
        || line.contains("Regex::new")
}

/// Whether the code of `scope` (string text excluded) references a
/// credential-named identifier.
fn references_credential(scope: &str, language: &LanguageIdentifier) -> bool {
    IDENTIFIER
        .find_iter(&code_without_string_text(scope, language))
        .any(|m| is_credential_identifier(m.as_str()))
}

pub struct SecretInExceptionMessageRule {
    id: RuleId,
}

impl SecretInExceptionMessageRule {
    pub fn new() -> Self {
        Self {
            id: RuleId::new("secrets:secret-in-exception-message").expect("valid rule id"),
        }
    }
}

impl Default for SecretInExceptionMessageRule {
    fn default() -> Self {
        Self::new()
    }
}

impl Rule for SecretInExceptionMessageRule {
    fn id(&self) -> &RuleId {
        &self.id
    }

    fn applies_to(&self, _language: &LanguageIdentifier) -> bool {
        true
    }

    fn default_severity(&self) -> Severity {
        Severity::Major
    }

    fn issue_type(&self) -> IssueType {
        IssueType::Vulnerability
    }

    fn metadata(&self) -> RuleMetadata {
        RuleMetadata {
            description: "An exception/error is constructed or re-raised with a credential-named value in its message. Secrets embedded in error messages leak through stack traces, crash reporters and error-tracking dashboards.".into(),
            tags: vec!["security".into(), "secrets".into(), "owasp-a09".into()],
            cwe: Some(209),
            produces_hotspots: false,
        }
    }

    fn check(&self, file: &SourceFile, ast: &AstNode) -> Vec<Finding> {
        if *ast.kind() != NodeKind::SourceUnit {
            return Vec::new();
        }
        if vord_rules_engine::is_test_only_path(file.path()) {
            return Vec::new();
        }
        let test_ranges = vord_rules_engine::rust_test_module_ranges(file.content());

        let mut findings = Vec::new();
        for (idx, line) in file.content().lines().enumerate() {
            let line_no = (idx + 1) as u32;
            if vord_rules_engine::in_ranges(&test_ranges, line_no) {
                continue;
            }
            if is_skippable_line(line) {
                continue;
            }

            // `throw`/`raise`/`Error(` carry the message after the marker:
            // `if (!token) throw new Error("...")` checks the credential, it
            // doesn't put it in the message. `.unwrap()`/`.expect(` panic
            // about the receiver chain before them, so they keep the line.
            let Some(marker) = EXCEPTION_MARKER.find(line) else {
                continue;
            };
            let is_unwrap = marker.as_str().starts_with('.');
            let scope = if is_unwrap { line } else { &line[marker.start()..] };
            if references_credential(scope, file.language()) {
                findings.push(Finding::new(
                    "exception/error appears to embed a credential-named value in its message; secrets in error messages leak through stack traces and crash reporters",
                    Span::new(line_no, 1, line_no, line.len().max(1) as u32),
                ));
            }
        }
        findings
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(path: &str, lang: LanguageIdentifier, code: &str) -> Vec<Finding> {
        let file = SourceFile::new(path, code, lang).unwrap();
        let ast = AstNode::new(
            NodeKind::SourceUnit,
            Span::new(1, 1, 1, code.len().max(1) as u32),
            code,
            vec![],
        );
        SecretInExceptionMessageRule::new().check(&file, &ast)
    }

    #[test]
    fn flags_thrown_error_with_token() {
        let code = "throw new Error(`invalid token: ${apiToken}`);\n";
        assert_eq!(
            check("app.ts", LanguageIdentifier::typescript(), code).len(),
            1
        );
    }

    #[test]
    fn flags_python_raise_with_password() {
        let code = "raise ValueError(f\"bad password: {password}\")\n";
        assert_eq!(check("auth.py", LanguageIdentifier::python(), code).len(), 1);
    }

    #[test]
    fn flags_rust_panic_with_secret() {
        let code = "panic!(\"failed to parse secret: {}\", secret);\n";
        assert_eq!(check("main.rs", LanguageIdentifier::rust(), code).len(), 1);
    }

    #[test]
    fn ignores_credential_words_in_static_message_text() {
        let ts = "if (!token) throw new Error('Missing authentication token');\n";
        assert!(check("useSendMessage.ts", LanguageIdentifier::typescript(), ts).is_empty());
        let py = "        return error(f\"Atlassian no pudo verificar el permiso {scope} del token.\")\n        return error(\"Atlassian no autoriza al token a usar el sitio de Jira configurado.\")\n";
        assert!(check("atlassian_mcp.py", LanguageIdentifier::python(), py).is_empty());
    }

    #[test]
    fn flags_credential_identifiers_concatenated_or_interpolated() {
        let ts = "throw new Error('bad credentials: ' + accessToken);\n";
        assert_eq!(check("a.ts", LanguageIdentifier::typescript(), ts).len(), 1);
        let py = "raise ValueError(\"bad key %s\" % api_key)\n";
        assert_eq!(check("a.py", LanguageIdentifier::python(), py).len(), 1);
        let rs = "panic!(\"bad {db_password}\");\n";
        assert_eq!(check("a.rs", LanguageIdentifier::rust(), rs).len(), 1);
    }

    #[test]
    fn ignores_exception_without_credential_keyword() {
        let code = "throw new Error(\"invalid request\");\n";
        assert!(check("app.ts", LanguageIdentifier::typescript(), code).is_empty());
    }

    #[test]
    fn ignores_credential_keyword_without_exception_marker() {
        let code = "const token = getToken();\n";
        assert!(check("app.ts", LanguageIdentifier::typescript(), code).is_empty());
    }

    #[test]
    fn ignores_unwrap_on_unrelated_object_named_after_a_credential() {
        // `.unwrap()`/`.expect()` on a config/provider object whose *name*
        // happens to contain a credential word isn't leaking a secret
        // value — no secret ever appears in the panic message.
        let code = "let cfg = token_provider.expect(\"provider must be configured\");\n";
        assert!(check("main.rs", LanguageIdentifier::rust(), code).is_empty());
    }

    #[test]
    fn still_flags_unwrap_with_credential_word_as_its_own_token() {
        let code = "let secret = std::env::var(\"API_SECRET\").unwrap();\n";
        assert_eq!(check("main.rs", LanguageIdentifier::rust(), code).len(), 1);
    }
}
