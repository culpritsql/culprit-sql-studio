//! Closed EXPLAIN QUERY PLAN and plan-tree redaction vocabularies for SQLite.

use culprit_model::{i18n::CatalogKey, plan::plan_redaction_codes as c};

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
pub const TEXT_MEASURES: &[(&str, u8)] = &[];
pub const JSON_KEYS: &[(&str, u8)] = &[];
pub const JSON_ENUMS: &[(&str, &[&str])] = &[];

pub const PROP_KEYS: &[(&str, u8)] = &[
    ("Alias", c::PROP_IDENT),
    ("Automatic Index", c::PROP_EXPR),
    ("Columns changed since capture", c::PROP_EXPR),
    ("Covering", c::PROP_BOOL),
    ("ElapsedMs", c::METRIC_DURATION),
    ("Filter", c::PROP_EXPR),
    ("Indexes on the table (catalog)", c::PROP_EXPR),
    ("LIMIT rows (sample)", c::METRIC_UINT),
    ("LastRunAt", c::PROP_TIMESTAMP),
    ("LimitRows", c::METRIC_UINT),
    ("Rows", c::METRIC_UINT),
    ("Table Missing", c::PROP_IDENT),
    ("Table not in the catalog", c::PROP_IDENT),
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
