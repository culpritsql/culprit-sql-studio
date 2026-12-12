//! Closed EXPLAIN JSON and plan-tree redaction vocabularies for ClickHouse.

use culprit_model::{i18n::CatalogKey, plan::plan_redaction_codes as c};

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
pub const TEXT_MEASURES: &[(&str, u8)] = &[];

pub const JSON_KEYS: &[(&str, u8)] = &[
    ("BranchTimeNs", c::JSON_METRIC),
    ("Bytes", c::JSON_METRIC),
    ("Children", c::JSON_PRODUCT_IDS),
    ("Description", c::JSON_DESCRIPTION),
    ("IO", c::JSON_CONTAINER),
    ("Indexes", c::JSON_CONTAINER),
    ("Initial Granules", c::JSON_METRIC),
    ("Initial Parts", c::JSON_METRIC),
    ("Node Id", c::JSON_PRODUCT_ID),
    ("Node Type", c::JSON_ENUM_OP),
    ("NodeId", c::JSON_PRODUCT_ID),
    ("NodeType", c::JSON_ENUM_OP),
    ("Nodes", c::JSON_CONTAINER),
    ("OutputRows", c::JSON_METRIC),
    ("Plan", c::JSON_CONTAINER),
    ("Plans", c::JSON_CONTAINER),
    ("Root", c::JSON_PRODUCT_ID),
    ("Rows", c::JSON_METRIC),
    ("Selected Granules", c::JSON_METRIC),
    ("Selected Parts", c::JSON_METRIC),
    ("Stages", c::JSON_CONTAINER),
    ("Statistics", c::JSON_CONTAINER),
    ("StepTimeNs", c::JSON_METRIC),
    ("Time", c::JSON_CONTAINER),
    ("Version", c::JSON_METRIC),
];

pub const JSON_ENUMS: &[(&str, &[&str])] =
    &[("Type", &["BloomFilter", "DataSkipping", "MinMax", "Partition", "PrimaryKey", "Projection", "Set", "Skip"])];

pub const PROP_KEYS: &[(&str, u8)] = &[
    ("Bytes", c::PROP_METRIC),
    ("Columns changed since capture", c::PROP_EXPR),
    ("ElapsedMs", c::PROP_METRIC),
    ("Filter", c::PROP_EXPR),
    ("Indexes on the table (catalog)", c::PROP_EXPR),
    ("Initial Granules", c::PROP_METRIC),
    ("Initial Parts", c::PROP_METRIC),
    ("LIMIT rows (sample)", c::PROP_METRIC),
    ("LastRunAt", c::PROP_TIMESTAMP),
    ("LimitRows", c::PROP_METRIC),
    ("Rows", c::PROP_METRIC),
    ("Selected Granules", c::PROP_METRIC),
    ("Selected Parts", c::PROP_METRIC),
    ("Table Missing", c::PROP_IDENT),
    ("Table not in the catalog", c::PROP_IDENT),
];

pub const PROP_ENUMS: &[(&str, &[&str])] = &[("Index Kind", &["minmax", "primary", "set", "skip"])];

pub const FACT_ENUMS: &[(&str, &[&str])] = &[
    ("flavor", &["clickhouse"]),
    ("index_method", &["minmax", "primary", "set", "skip"]),
    ("table_kind", &["materialized view", "mergetree", "table", "view"]),
];

pub const FACT_CATALOG_KEYS: &[(&str, &[CatalogKey<'static>])] = &[];
