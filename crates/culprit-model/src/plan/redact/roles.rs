//! What an engine's tables say about each value a plan may show. A value that doesn't read as declared is hidden.

/// A figure, wherever it appears.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanMetric {
    Uint,
    Decimal,
    Size,
    Percent,
    Duration,
}

/// The value after a label in a text plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextMeasure {
    Count,
    SignedInt,
    TimeMs,
    Size,
    Buffers,
    SortMethod,
    HeapBlocks,
    Batches,
    IoTimings,
    JitOptions,
    JitTiming,
    CacheStats,
    Wal,
    StorageTime,
    Empty,
}

/// The value of a key in a JSON plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JsonKeyRole {
    Container,
    Ident,
    ProductId,
    ProductIds,
    Expr,
    EnumOp,
    Bool,
    Description,
    Statement,
    Metric(PlanMetric),
}

/// A display property of a plan or of one of its steps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PropKeyRole {
    Ident,
    Timestamp,
    Expr,
    Bool,
    SignedInt,
    HexHash,
    Version,
    Json,
    Metric(PlanMetric),
}
