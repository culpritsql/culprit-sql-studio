//! Closed EXPLAIN JSON and plan-tree redaction vocabularies for ClickHouse.

use culprit_model::{
    i18n::CatalogKey,
    plan::{
        JsonKeyRole,
        PlanMetric::{Duration, Uint},
        PropKeyRole, TextMeasure,
    },
};

pub const TRAILING_METRIC_KEYS: &[&str] = &[];

pub const SENSITIVE_OPERATORS: &[&str] = &[
    "ReadFromFile",
    "ReadFromRemote",
    "ReadFromRemoteParallelReplicas",
    "ReadFromS3",
    "ReadFromStorage",
    "ReadFromURL",
];

pub const TABLE_OPERATORS: &[&str] = &["ReadFromMemoryStorage", "ReadFromMergeTree", "ReadFromTable"];

pub const SAFE_DESCRIPTIONS: &[&str] = &[
    "After GROUP BY",
    "Before GROUP BY",
    "Before LIMIT BY",
    "Before ORDER BY",
    "Before WINDOW",
    "Change column names to column identifiers",
    "Having",
    "Projection",
    "Where",
    "…",
];

pub const OPERATORS: &[&str] = &[
    "Aggregating",
    "ArrayJoin",
    "BuildRuntimeFilter",
    "CreatingSet",
    "CreatingSets",
    "Cube",
    "DelayedCreatingSets",
    "Distinct",
    "Expression",
    "Extremes",
    "FilledJoin",
    "FilledTransform",
    "Filter",
    "FinishSorting",
    "IntersectOrExcept",
    "Join",
    "Limit",
    "LimitBy",
    "MergeSorting",
    "MergingAggregated",
    "Offset",
    "PartialSorting",
    "ReadFromFile",
    "ReadFromMemoryStorage",
    "ReadFromMergeTree",
    "ReadFromNull",
    "ReadFromPreparedSource",
    "ReadFromRemote",
    "ReadFromRemoteParallelReplicas",
    "ReadFromS3",
    "ReadFromStorage",
    "ReadFromSystemNumbers",
    "ReadFromTable",
    "ReadFromURL",
    "ReadNothing",
    "Rollup",
    "Sorting",
    "TotalsAfterHaving",
    "Union",
    "Window",
];

pub const TEXT_LABELS: &[&str] = &[];
pub const TEXT_MEASURES: &[(&str, TextMeasure)] = &[];

pub const JSON_KEYS: &[(&str, JsonKeyRole)] = &[
    ("BranchTimeNs", JsonKeyRole::Metric(Uint)),
    ("Bytes", JsonKeyRole::Metric(Uint)),
    ("Children", JsonKeyRole::ProductIds),
    ("Description", JsonKeyRole::Description),
    ("IO", JsonKeyRole::Container),
    ("Indexes", JsonKeyRole::Container),
    ("Initial Granules", JsonKeyRole::Metric(Uint)),
    ("Initial Parts", JsonKeyRole::Metric(Uint)),
    ("Node Id", JsonKeyRole::ProductId),
    ("Node Type", JsonKeyRole::EnumOp),
    ("NodeId", JsonKeyRole::ProductId),
    ("NodeType", JsonKeyRole::EnumOp),
    ("Nodes", JsonKeyRole::Container),
    ("OutputRows", JsonKeyRole::Metric(Uint)),
    ("Plan", JsonKeyRole::Container),
    ("Plans", JsonKeyRole::Container),
    ("Root", JsonKeyRole::ProductId),
    ("Rows", JsonKeyRole::Metric(Uint)),
    ("Selected Granules", JsonKeyRole::Metric(Uint)),
    ("Selected Parts", JsonKeyRole::Metric(Uint)),
    ("Stages", JsonKeyRole::Container),
    ("Statistics", JsonKeyRole::Container),
    ("StepTimeNs", JsonKeyRole::Metric(Uint)),
    ("Time", JsonKeyRole::Container),
    ("Version", JsonKeyRole::Metric(Uint)),
];

pub const JSON_ENUMS: &[(&str, &[&str])] =
    &[("Type", &["BloomFilter", "DataSkipping", "MinMax", "Partition", "PrimaryKey", "Projection", "Set", "Skip"])];

pub const PROP_KEYS: &[(&str, PropKeyRole)] = &[
    ("Bytes", PropKeyRole::Metric(Uint)),
    ("Columns changed since capture", PropKeyRole::Expr),
    ("ElapsedMs", PropKeyRole::Metric(Duration)),
    ("Filter", PropKeyRole::Expr),
    ("Indexes on the table (catalog)", PropKeyRole::Expr),
    ("Initial Granules", PropKeyRole::Metric(Uint)),
    ("Initial Parts", PropKeyRole::Metric(Uint)),
    ("LIMIT rows (sample)", PropKeyRole::Metric(Uint)),
    ("LastRunAt", PropKeyRole::Timestamp),
    ("LimitRows", PropKeyRole::Metric(Uint)),
    ("Rows", PropKeyRole::Metric(Uint)),
    ("Selected Granules", PropKeyRole::Metric(Uint)),
    ("Selected Parts", PropKeyRole::Metric(Uint)),
    ("Table Missing", PropKeyRole::Ident),
    ("Table not in the catalog", PropKeyRole::Ident),
];

pub const PROP_ENUMS: &[(&str, &[&str])] = &[("Index Kind", &["minmax", "primary", "set", "skip"])];

pub const FACT_ENUMS: &[(&str, &[&str])] = &[
    ("flavor", &["clickhouse"]),
    ("index_method", &["minmax", "primary", "set", "skip"]),
    ("table_kind", &["materialized view", "mergetree", "table", "view"]),
];

pub const FACT_CATALOG_KEYS: &[(&str, &[CatalogKey<'static>])] = &[];
