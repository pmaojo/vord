//! Rule: persistence mapping declared on a domain type — an ORM annotation, a
//! mapped base class, a `#[derive(Queryable)]`. The model now has two masters:
//! the business rule it exists to express, and the table it has to match. Every
//! schema migration becomes a domain change, and the aggregate's shape is
//! decided by what the database can store.
//!
//! The hexagonal answer is a separate persistence model in the adapter that
//! translates to and from the domain type, which is precisely the mapping work
//! an ORM annotation exists to avoid — so this rule is a genuine trade-off
//! called out loud, not a bug report. It is scoped to the *domain layer* only:
//! the same annotations on an `infrastructure/` row type are exactly right.
//!
//! Per-file (`Rule`): an annotation is a local fact.
//!
//! The annotation roster mirrors what Semgrep's per-framework packs recognize
//! for the same libraries (`semgrep-rules/python/{django,sqlalchemy}`,
//! `javascript/sequelize`, `typescript/nestjs`) — a fixed list of the mapping
//! markers each ORM actually uses.

use vord_ast::{AstNode, LanguageIdentifier, NodeKind, SourceFile};
use vord_import_graph::LayerTaxonomy;
use vord_rules_engine::{Finding, IssueType, Rule, RuleId, RuleMetadata, Severity};

use crate::common::is_other;

/// TypeScript/JavaScript decorator markers: TypeORM, Sequelize (`sequelize-
/// typescript`), Nest/Mongoose schemas, MikroORM.
const TS_DECORATORS: &[&str] = &[
    "Entity",
    "Table",
    "Column",
    "PrimaryGeneratedColumn",
    "PrimaryColumn",
    "ManyToOne",
    "OneToMany",
    "ManyToMany",
    "OneToOne",
    "JoinColumn",
    "JoinTable",
    "Schema",
    "Prop",
    "Model",
    "ForeignKey",
    "BelongsTo",
    "HasMany",
    "Property",
];

/// Python mapped-base classes and mapping helpers: Django, SQLAlchemy (both the
/// declarative and the 2.0 style), SQLModel, MongoEngine, Beanie.
const PYTHON_BASES: &[&str] = &[
    "models.Model",
    "DeclarativeBase",
    "SQLModel",
    "Document",
    "EmbeddedDocument",
    "Base",
];
/// Base names common enough outside an ORM that they only count alongside
/// an ORM import ([`imports_python_orm`]).
const PYTHON_GENERIC_BASES: &[&str] = &["Base", "Document", "EmbeddedDocument"];
/// Top-level modules of the Python ORMs/ODMs whose bases are listed above.
const PYTHON_ORM_MODULES: &[&str] = &[
    "sqlalchemy", "sqlmodel", "django", "mongoengine", "beanie", "tortoise", "peewee", "pony",
];

/// Whether the file imports an ORM module (`import sqlalchemy`, `from
/// sqlalchemy.orm import ...`, or a local `from .db import Base`/`from
/// app.models import Base` that re-exports a declarative base).
fn imports_python_orm(ast: &AstNode) -> bool {
    ast.descendants()
        .filter(|n| is_other(n, "import_statement") || is_other(n, "import_from_statement"))
        .any(|import| {
            let text = import.text();
            let module = text
                .trim_start_matches("from")
                .trim_start_matches("import")
                .trim_start()
                .trim_start_matches('.');
            let root = module.split(['.', ' ', ',']).next().unwrap_or("");
            PYTHON_ORM_MODULES.contains(&root)
                || (is_other(import, "import_from_statement")
                    && text.split_whitespace().any(|w| w.trim_matches(',') == "Base"))
        })
}

const PYTHON_MAPPERS: &[&str] = &[
    "Column(",
    "mapped_column(",
    "relationship(",
    "declarative_base(",
    "ForeignKey(",
];

/// Go markers: a `gorm:`/`db:`/`bson:` column tag on a struct field, or an
/// embedded `gorm.Model`. Go has no annotations, so the mapping rides on struct
/// tags — string literals in field position, which is why they are matched on the
/// `field_declaration` that carries them rather than anywhere in the file.
const GO_TAG_MARKERS: &[&str] = &["gorm:", "db:", "bson:", "sql:"];
const GO_EMBEDDED_MARKERS: &[&str] = &["gorm.Model", "bun.BaseModel", "ent.Schema"];

/// Rust derive/attribute markers: Diesel, SQLx, SeaORM.
const RUST_MARKERS: &[&str] = &[
    "Queryable",
    "Insertable",
    "AsChangeset",
    "Identifiable",
    "Selectable",
    "FromRow",
    "DeriveEntityModel",
    "DeriveActiveModel",
    "diesel(",
    "sqlx(",
    "table_name",
    "sea_orm(",
];

/// Every persistence marker in this file: (marker text, span).
fn markers(file: &SourceFile, ast: &AstNode) -> Vec<(String, vord_ast::Span)> {
    let language = file.language();
    if *language == LanguageIdentifier::typescript() {
        return ast
            .descendants()
            .filter(|n| is_other(n, "decorator"))
            .filter_map(|node| {
                let name = node.text().trim_start_matches('@');
                let name = name.split(['(', '<', ' ']).next().unwrap_or(name).trim();
                TS_DECORATORS
                    .contains(&name)
                    .then(|| (format!("@{name}"), node.span()))
            })
            .collect();
    }
    if *language == LanguageIdentifier::python() {
        let mut found = Vec::new();
        for class in ast
            .descendants()
            .filter(|n| is_other(n, "class_definition"))
        {
            let Some(bases) = class
                .children()
                .iter()
                .find(|c| is_other(c, "argument_list"))
            else {
                continue;
            };
            // Each base compared whole: `BaseModel` (Pydantic) or
            // `MyDocument` merely *contain* a mapped-base name. Generic
            // names (`Base`, `Document`) are only an ORM base when the file
            // imports an ORM.
            if let Some(base) = bases.children().iter().find_map(|base| {
                PYTHON_BASES.iter().find(|name| {
                    base.text().trim() == **name
                        && (!PYTHON_GENERIC_BASES.contains(*name) || imports_python_orm(ast))
                })
            }) {
                found.push((base.to_string(), class.span()));
            }
        }
        for call in ast.descendants().filter(|n| *n.kind() == NodeKind::Call) {
            let text = call.text();
            if let Some(mapper) = PYTHON_MAPPERS
                .iter()
                .find(|mapper| text.starts_with(*mapper))
            {
                found.push((mapper.trim_end_matches('(').to_string(), call.span()));
            }
        }
        return found;
    }
    if *language == LanguageIdentifier::go() {
        return ast
            .descendants()
            .filter(|n| is_other(n, "field_declaration"))
            .filter_map(|field| {
                let tag = field
                    .children()
                    .iter()
                    .find(|c| *c.kind() == NodeKind::StringLiteral)
                    .and_then(|literal| {
                        GO_TAG_MARKERS
                            .iter()
                            .find(|marker| literal.text().contains(*marker))
                    })
                    .map(|marker| marker.trim_end_matches(':').to_string());
                let embedded = GO_EMBEDDED_MARKERS
                    .iter()
                    .find(|marker| field.text().trim_start().starts_with(*marker))
                    .map(|marker| marker.to_string());
                tag.or(embedded).map(|marker| (marker, field.span()))
            })
            .collect();
    }
    if *language == LanguageIdentifier::rust() {
        return ast
            .descendants()
            .filter(|n| is_other(n, "attribute_item"))
            .filter_map(|node| {
                let text = node.text();
                RUST_MARKERS
                    .iter()
                    .find(|marker| text.contains(*marker))
                    .map(|marker| (marker.trim_end_matches('(').to_string(), node.span()))
            })
            .collect();
    }
    Vec::new()
}

pub struct PersistenceInDomainRule {
    id: RuleId,
    taxonomy: LayerTaxonomy,
}

impl PersistenceInDomainRule {
    pub fn new() -> Self {
        Self::with_taxonomy(LayerTaxonomy::default())
    }

    /// Same rule, recognizing the domain layer through a project's declared
    /// `[[architecture.layer]]` taxonomy as well as the zero-config
    /// heuristic — see `HexagonalLayerRule::with_taxonomy` for why this is a
    /// strict extension of [`Self::new`].
    pub fn with_taxonomy(taxonomy: LayerTaxonomy) -> Self {
        Self {
            id: RuleId::new("ddd:persistence-in-domain").expect("valid rule id"),
            taxonomy,
        }
    }
}

impl Default for PersistenceInDomainRule {
    fn default() -> Self {
        Self::new()
    }
}

impl Rule for PersistenceInDomainRule {
    fn id(&self) -> &RuleId {
        &self.id
    }

    fn applies_to(&self, language: &LanguageIdentifier) -> bool {
        [
            LanguageIdentifier::typescript(),
            LanguageIdentifier::python(),
            LanguageIdentifier::rust(),
            LanguageIdentifier::go(),
        ]
        .contains(language)
    }

    fn default_severity(&self) -> Severity {
        Severity::Minor
    }

    fn remediation_effort_minutes(&self) -> u32 {
        60
    }

    fn issue_type(&self) -> IssueType {
        IssueType::CodeSmell
    }

    fn metadata(&self) -> RuleMetadata {
        RuleMetadata {
            description: "A domain type carries persistence mapping (ORM annotation, mapped base class, row-mapping derive), so its shape is decided by the database schema. Keep a separate persistence model in the adapter and translate.".into(),
            tags: vec!["ddd".into(), "hexagonal".into(), "persistence-ignorance".into()],
            cwe: None,
            produces_hotspots: false,
        }
    }

    fn check(&self, file: &SourceFile, ast: &AstNode) -> Vec<Finding> {
        if !self.taxonomy.is_domain(file.path())
            || vord_rules_engine::is_test_only_path(file.path())
        {
            return Vec::new();
        }
        markers(file, ast)
            .into_iter()
            .map(|(marker, span)| {
                Finding::new(
                    format!(
                        "`{marker}` maps this domain type to a database schema — the model now answers to the table as well as to the business rule; keep the mapping on a persistence model in the adapter and translate to the domain type"
                    ),
                    span,
                )
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vord_rules_engine::AstParser;

    fn check(path: &str, code: &str, language: LanguageIdentifier) -> Vec<Finding> {
        let file = SourceFile::new(path, code, language.clone()).unwrap();
        let ast = if language == LanguageIdentifier::typescript() {
            vord_parser_typescript::TypeScriptParser::new()
                .parse(&file)
                .unwrap()
        } else if language == LanguageIdentifier::python() {
            vord_parser_python::PythonParser::new()
                .parse(&file)
                .unwrap()
        } else if language == LanguageIdentifier::go() {
            vord_parser_go::GoParser::new().parse(&file).unwrap()
        } else {
            vord_parser_rust::RustParser::new().parse(&file).unwrap()
        };
        PersistenceInDomainRule::new().check(&file, &ast)
    }

    #[test]
    fn flags_typeorm_decorators_on_a_domain_entity() {
        let code =
            "@Entity()\nexport class Order {\n  @PrimaryGeneratedColumn()\n  id: number;\n}\n";
        let findings = check(
            "src/domain/order.ts",
            code,
            LanguageIdentifier::typescript(),
        );
        assert_eq!(findings.len(), 2);
        assert!(
            findings[0].message.contains("`@Entity`"),
            "{}",
            findings[0].message
        );
    }

    #[test]
    fn silent_on_the_same_decorators_in_the_infrastructure_layer() {
        let code = "@Entity()\nexport class OrderRow {\n  @Column()\n  id: number;\n}\n";
        assert!(
            check(
                "src/infrastructure/order_row.ts",
                code,
                LanguageIdentifier::typescript()
            )
            .is_empty()
        );
    }

    #[test]
    fn silent_on_unrelated_decorators() {
        let code = "@Injectable()\nexport class OrderPolicy {}\n";
        assert!(
            check(
                "src/domain/order_policy.ts",
                code,
                LanguageIdentifier::typescript()
            )
            .is_empty()
        );
    }

    #[test]
    fn flags_a_django_model_base_in_the_domain() {
        let code = "class Order(models.Model):\n    pass\n";
        let findings = check("src/domain/order.py", code, LanguageIdentifier::python());
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("models.Model"));
    }

    #[test]
    fn flags_a_sqlalchemy_column_mapping_in_the_domain() {
        let code = "class Order:\n    id = Column(Integer, primary_key=True)\n";
        let findings = check("src/domain/order.py", code, LanguageIdentifier::python());
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("Column"));
    }

    #[test]
    fn silent_on_a_plain_python_entity() {
        let code = "class Order:\n    def __init__(self, total):\n        self.total = total\n";
        assert!(check("src/domain/order.py", code, LanguageIdentifier::python()).is_empty());
    }

    #[test]
    fn silent_on_a_pydantic_base_model_entity() {
        let code = "from abc import ABC\nfrom pydantic import BaseModel\n\n\nclass Entity(BaseModel, ABC):\n    id: str\n";
        assert!(check("src/app/domain/entities.py", code, LanguageIdentifier::python()).is_empty());
    }

    #[test]
    fn flags_a_sqlalchemy_declarative_base_in_the_domain() {
        let code = "from app.db import Base\n\n\nclass Order(Base):\n    __tablename__ = \"orders\"\n";
        let findings = check("src/domain/order.py", code, LanguageIdentifier::python());
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("`Base`"), "{}", findings[0].message);
    }

    #[test]
    fn silent_on_a_generic_base_without_an_orm_import() {
        let code = "class Base:\n    pass\n\n\nclass Order(Base):\n    pass\n";
        assert!(check("src/domain/order.py", code, LanguageIdentifier::python()).is_empty());
    }

    #[test]
    fn flags_a_diesel_derive_on_a_domain_struct() {
        let code = "#[derive(Queryable, Insertable)]\npub struct Order {\n    pub id: i32,\n}\n";
        let findings = check("src/domain/order.rs", code, LanguageIdentifier::rust());
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("Queryable"));
    }

    #[test]
    fn silent_on_an_ordinary_rust_derive() {
        let code = "#[derive(Clone, Debug, PartialEq)]\npub struct Order {\n    pub id: i32,\n}\n";
        assert!(check("src/domain/order.rs", code, LanguageIdentifier::rust()).is_empty());
    }

    #[test]
    fn flags_a_gorm_struct_tag_on_a_go_domain_type() {
        let code = "package domain\n\ntype Order struct {\n\tID string `gorm:\"primaryKey\"`\n}\n";
        let findings = check("internal/domain/order.go", code, LanguageIdentifier::go());
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0].message.contains("gorm"));
    }

    #[test]
    fn silent_on_a_plain_go_domain_struct() {
        let code = "package domain\n\ntype Order struct {\n\tID string\n\tTotal int64\n}\n";
        assert!(check("internal/domain/order.go", code, LanguageIdentifier::go()).is_empty());
    }

    #[test]
    fn silent_in_test_only_paths() {
        let code = "@Entity()\nexport class Order {}\n";
        assert!(
            check(
                "tests/domain/order.ts",
                code,
                LanguageIdentifier::typescript()
            )
            .is_empty()
        );
    }
}
