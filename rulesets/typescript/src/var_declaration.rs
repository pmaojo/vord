//! Rule: flags `var` in favor of `let`/`const`. `var` is function-scoped
//! (not block-scoped) and hoisted with no temporal-dead-zone protection, so
//! it silently survives outside the block it looks like it belongs to and
//! can be read before its declaration runs — `let`/`const` closes both
//! holes. tree-sitter-typescript already tells `var` apart from `let`/
//! `const` at the grammar level: only `var` produces a `variable_declaration`
//! node; `let`/`const` produce `lexical_declaration`.

use vord_ast::{AstNode, LanguageIdentifier, SourceFile};
use vord_rules_engine::{Finding, IssueType, Rule, RuleId, RuleMetadata, Severity};

use crate::common::is_other;

pub struct VarDeclarationRule {
    id: RuleId,
}

impl VarDeclarationRule {
    pub fn new() -> Self {
        Self {
            id: RuleId::new("typescript:var-declaration").expect("valid rule id"),
        }
    }
}

impl Default for VarDeclarationRule {
    fn default() -> Self {
        Self::new()
    }
}

impl Rule for VarDeclarationRule {
    fn id(&self) -> &RuleId {
        &self.id
    }

    fn applies_to(&self, lang: &LanguageIdentifier) -> bool {
        *lang == LanguageIdentifier::typescript()
    }

    fn default_severity(&self) -> Severity {
        Severity::Minor
    }

    fn issue_type(&self) -> IssueType {
        IssueType::CodeSmell
    }

    fn remediation_effort_minutes(&self) -> u32 {
        2
    }

    fn metadata(&self) -> RuleMetadata {
        RuleMetadata {
            description: "`var` is function-scoped and hoisted with no temporal-dead-zone protection, unlike block-scoped `let`/`const`; prefer `let`/`const`.".into(),
            tags: vec!["typescript".into(), "pitfall".into()],
            cwe: None,
            produces_hotspots: false,
        }
    }

    fn check(&self, _file: &SourceFile, ast: &AstNode) -> Vec<Finding> {
        let mut findings = Vec::new();
        collect_runtime_vars(ast, &mut findings);
        findings
    }
}

/// Collects `var` declarations outside ambient context. Inside `declare
/// global { ... }` / `declare var` / `declare module` a `var` is a type
/// declaration, not a runtime binding, and it is the only form that
/// extends `globalThis` (`let`/`const` there do not), so it is not a
/// pitfall to replace.
fn collect_runtime_vars(node: &AstNode, findings: &mut Vec<Finding>) {
    if is_other(node, "ambient_declaration") {
        return;
    }
    if is_other(node, "variable_declaration") {
        findings.push(Finding::new(
            "`var` is function-scoped and hoisted; use `let` or `const` instead",
            node.span(),
        ));
    }
    for child in node.children() {
        collect_runtime_vars(child, findings);
    }
}

#[cfg(test)]
mod tests {
    use vord_ast::SourceFile;
    use vord_rules_engine::AstParser;

    use super::*;

    fn check(code: &str) -> Vec<Finding> {
        let file = SourceFile::new("t.ts", code, LanguageIdentifier::typescript()).unwrap();
        let ast = vord_parser_typescript::TypeScriptParser::new()
            .parse(&file)
            .unwrap();
        VarDeclarationRule::new().check(&file, &ast)
    }

    #[test]
    fn flags_var() {
        let findings = check("var x = 1;\n");
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn allows_let_and_const() {
        assert!(check("let y = 2;\nconst z = 3;\n").is_empty());
    }

    #[test]
    fn allows_var_in_declare_global_and_declare_var() {
        let code = "declare global {\n  var __BACKOFFICE_LANGUAGE__: string | undefined\n}\ndeclare var VERSION: string;\nexport {};\n";
        assert!(check(code).is_empty());
    }

    #[test]
    fn still_flags_var_next_to_an_ambient_declaration() {
        let code = "declare global {\n  var G: string\n}\nvar x = 1;\nexport {};\n";
        assert_eq!(check(code).len(), 1);
    }
}
