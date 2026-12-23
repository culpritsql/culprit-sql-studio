//! Closed EXPLAIN QUERY PLAN and plan-tree redaction vocabularies for SQLite.

use culprit_model::{
    i18n::CatalogKey,
    plan::{
        JsonKeyRole,
        PlanMetric::{Duration, Uint},
        PropKeyRole, TextMeasure,
    },
};

pub const TRAILING_METRIC_KEYS: &[&str] = &[];

pub const OPERATORS: &[&str] = &[
    "AUTOMATIC",
    "Automatic Index",
    "BLOOM FILTER ON",
    "Bloom Filter",
    "CO-ROUTINE",
    "COMPOUND",
    "COMPOUND SUBQUERIES",
    "Co-routine",
    "Compound Subqueries",
    "EXCEPT",
    "Except",
    "INTERSECT",
    "Intersect",
    "LIST SUBQUERIES",
    "List Subqueries",
    "MATERIALIZE",
    "MERGE",
    "MULTI-INDEX OR",
    "Materialize",
    "Merge",
    "Multi-index Or",
    "QUERY PLAN",
    "SCALAR SUBQUERY",
    "SCAN",
    "SEARCH",
    "Scalar Subquery",
    "Scan",
    "Search",
    "Temp B-Tree",
    "UNION",
    "UNION ALL",
    "USE TEMP B-TREE",
    "Union",
    "Union All",
];

pub const TEXT_LABELS: &[&str] = &[];
pub const TEXT_MEASURES: &[(&str, TextMeasure)] = &[];
pub const JSON_KEYS: &[(&str, JsonKeyRole)] = &[];
pub const JSON_ENUMS: &[(&str, &[&str])] = &[];

pub const PROP_KEYS: &[(&str, PropKeyRole)] = &[
    ("Alias", PropKeyRole::Ident),
    ("Automatic Index", PropKeyRole::Expr),
    ("Columns changed since capture", PropKeyRole::Expr),
    ("Covering", PropKeyRole::Bool),
    ("ElapsedMs", PropKeyRole::Metric(Duration)),
    ("Filter", PropKeyRole::Expr),
    ("Indexes on the table (catalog)", PropKeyRole::Expr),
    ("LIMIT rows (sample)", PropKeyRole::Metric(Uint)),
    ("LastRunAt", PropKeyRole::Timestamp),
    ("LimitRows", PropKeyRole::Metric(Uint)),
    ("Rows", PropKeyRole::Metric(Uint)),
    ("Table Missing", PropKeyRole::Ident),
    ("Table not in the catalog", PropKeyRole::Ident),
];

pub const PROP_ENUMS: &[(&str, &[&str])] = &[
    ("Index Kind", &["btree"]),
    ("Join", &["left", "right"]),
    ("Statistics maintenance", &["ANALYZE"]),
    ("Temp B-Tree", &["FOR DISTINCT", "FOR GROUP BY", "FOR ORDER BY", "FOR RIGHT PART OF ORDER BY"]),
];

pub const FACT_ENUMS: &[(&str, &[&str])] = &[
    ("flavor", &["sqlite"]),
    ("index_method", &["btree"]),
    ("statistics_maintenance", &["ANALYZE"]),
    ("synthetic_index", &["automatic index", "integer primary key", "primary key"]),
    ("table_kind", &["table", "view", "virtual"]),
];

#[cfg(feature = "native-profile")]
pub const FACT_CATALOG_KEYS: &[(&str, &[CatalogKey<'static>])] = &[
    ("Generic Plan", &[culprit_model::catalog_key!("provider.sqlite.plan.without_values")]),
    ("generic_plan_reason", &[culprit_model::catalog_key!("provider.sqlite.plan.without_values")]),
];

#[cfg(not(feature = "native-profile"))]
pub const FACT_CATALOG_KEYS: &[(&str, &[CatalogKey<'static>])] = &[];
