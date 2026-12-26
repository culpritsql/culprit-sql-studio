//! The Showplan fragment roots, attribute types and bounded vocabularies allowed in a shared plan.
use crate::plan::redaction;

#[derive(Clone, Copy)]
pub(super) enum AttrClass {
    TextSql,
    TextExpr,
    Boundary,
    ParameterType,
    MemoryFeedback,
    SqlIdent,
    SqlIdentChain,
    SqlType,
    Number,
    SignedInt,
    Bool,
    HexHash,
    /// Shown only if it is made of nothing in the text.
    Handle,
    Version,
    Timestamp,
    Enum(&'static [&'static str]),
    Mask,
}

const STATEMENT_TYPES: &[&str] = &[
    "ALTER FUNCTION",
    "ALTER INDEX",
    "ALTER PROCEDURE",
    "ALTER TABLE",
    "ALTER VIEW",
    "ASSIGN",
    "BACKUP",
    "BEGIN CATCH",
    "BEGIN TRAN",
    "BEGIN TRY",
    "BULK INSERT",
    "CHECKPOINT",
    "CLOSE CURSOR",
    "COMMIT TRAN",
    "COND",
    "COND WITH QUERY",
    "CREATE FUNCTION",
    "CREATE INDEX",
    "CREATE PROCEDURE",
    "CREATE STATISTICS",
    "CREATE TABLE",
    "CREATE VIEW",
    "DBCC",
    "DEALLOCATE CURSOR",
    "DECLARE",
    "DELETE",
    "DROP FUNCTION",
    "DROP INDEX",
    "DROP PROCEDURE",
    "DROP TABLE",
    "DROP VIEW",
    "END CATCH",
    "END TRY",
    "EXEC",
    "EXECUTE PROC",
    "FETCH",
    "GOTO",
    "INSERT",
    "INSERT EXEC",
    "MERGE",
    "OPEN CURSOR",
    "PRINT",
    "RAISERROR",
    "RECEIVE",
    "RESTORE",
    "RETURN",
    "ROLLBACK TRAN",
    "SAVE TRAN",
    "SELECT",
    "SELECT INTO",
    "SEND",
    "SET ON/OFF",
    "SET OPTION",
    "THROW",
    "TRUNCATE TABLE",
    "UPDATE",
    "UPDATE STATISTICS",
    "USE DATABASE",
    "WAITFOR",
];

const INDEX_KINDS: &[&str] = &[
    "Clustered",
    "ClusteredColumnStore",
    "Heap",
    "NonClustered",
    "NonClusteredColumnStore",
    "NonClusteredHash",
    "PrimaryXML",
    "SecondaryXML",
    "Spatial",
    "ViewClustered",
    "ViewNonClustered",
    "XML",
];

const COMPARE_OPS: &[&str] =
    &["BINARY IS", "BINARY IS NOT", "EQ", "GE", "GT", "IS", "IS NOT", "LE", "LIKE", "LT", "NE"];
const LOGICAL_OPERATIONS: &[&str] = &["AND", "IS NOT NULL", "IS NULL", "NOT", "OR"];
const SCAN_TYPES: &[&str] = &["EQ", "GE", "GT", "IS", "IS NOT", "LE", "LT", "NE"];
const AGG_TYPES: &[&str] = &[
    "ANY",
    "AVG",
    "CHECKSUM_AGG",
    "COUNT",
    "COUNT*",
    "COUNT_BIG",
    "COUNT_BIG*",
    "MAX",
    "MIN",
    "STDEV",
    "STDEVP",
    "STRING_AGG",
    "SUM",
    "VAR",
    "VARP",
    "XMLAGG",
];
const PARTITIONING_TYPES: &[&str] = &["Broadcast", "Demand", "Hash", "Range", "RoundRobin"];
const ESTIMATED_JOIN_TYPES: &[&str] = &["Hash Match", "Merge Join", "Nested Loops"];
const CLONE_ACCESS_SCOPES: &[&str] = &["Both", "Local", "None", "Primary", "Secondary"];
const WAIT_TYPES: &[&str] = &[
    "ASYNC_IO_COMPLETION",
    "ASYNC_NETWORK_IO",
    "BPSORT",
    "CMEMTHREAD",
    "CXCONSUMER",
    "CXPACKET",
    "CXSYNC_CONSUMER",
    "CXSYNC_PORT",
    "EXECSYNC",
    "IO_COMPLETION",
    "LATCH_EX",
    "LATCH_SH",
    "LATCH_UP",
    "LCK_M_IS",
    "LCK_M_IX",
    "LCK_M_S",
    "LCK_M_SCH_M",
    "LCK_M_SCH_S",
    "LCK_M_U",
    "LCK_M_X",
    "MEMORY_ALLOCATION_EXT",
    "OLEDB",
    "PAGEIOLATCH_EX",
    "PAGEIOLATCH_SH",
    "PAGEIOLATCH_UP",
    "PAGELATCH_EX",
    "PAGELATCH_SH",
    "PAGELATCH_UP",
    "PREEMPTIVE_OS_WRITEFILEGATHER",
    "RESERVED_MEMORY_ALLOCATION_EXT",
    "RESOURCE_SEMAPHORE",
    "RESOURCE_SEMAPHORE_QUERY_COMPILE",
    "SLEEP_TASK",
    "SOS_SCHEDULER_YIELD",
    "SOS_WORK_DISPATCHER",
    "THREADPOOL",
    "WRITELOG",
];

fn is_statement(element: &str) -> bool {
    matches!(element, "StmtSimple" | "StmtCond" | "StmtUseDb" | "StmtReceive" | "StmtCursor")
}

fn statement_attr(attr: &str) -> AttrClass {
    match attr {
        "StatementText" | "ParameterizedText" => AttrClass::TextSql,
        "StatementId"
        | "StatementCompId"
        | "StatementSubTreeCost"
        | "StatementEstRows"
        | "StatementParameterizationType"
        | "QueryVariantID"
        | "CardinalityEstimationModelVersion"
        | "DatabaseContextSettingsId"
        | "ParentObjectId"
        | "ObjectID"
        | "MAX_GRANT_PERCENT"
        | "MIN_GRANT_PERCENT" => AttrClass::Number,
        "StatementType" => AttrClass::Enum(STATEMENT_TYPES),
        "StatementOptmLevel" => AttrClass::Enum(&["FULL", "TRIVIAL"]),
        "StatementOptmEarlyAbortReason" => AttrClass::Enum(redaction::EARLY_ABORT_REASONS),
        "QueryHash" | "QueryPlanHash" => AttrClass::HexHash,
        "StatementSqlHandle" | "BatchSqlHandle" => AttrClass::Handle,
        "RetrievedFromCache" | "SecurityPolicyApplied" | "BatchModeOnRowStoreUsed" | "ContainsInlineScalarTsqlUdfs" => {
            AttrClass::Bool
        }
        _ => AttrClass::Mask,
    }
}

/// Every admitted attribute is scoped to its element. Unknown pairs always mask the value.
pub(super) fn classify_showplan_attr(element: &str, attr: &str) -> AttrClass {
    match (element, attr) {
        ("ShowPlanXML", "Version" | "Build") => AttrClass::Version,

        (tag, _) if is_statement(tag) => statement_attr(attr),

        (
            "QueryPlan",
            "CachedPlanSize"
            | "CompileTime"
            | "CompileCPU"
            | "CompileMemory"
            | "DegreeOfParallelism"
            | "EffectiveDOP"
            | "MemoryGrant"
            | "QueryVariantID"
            | "MAX_GRANT_PERCENT"
            | "MIN_GRANT_PERCENT",
        ) => AttrClass::Number,
        ("QueryPlan", "NonParallelPlanReason") => AttrClass::Enum(redaction::NON_PARALLEL_REASONS),
        ("QueryPlan", "RetrievedFromCache" | "BatchModeOnRowStoreUsed" | "ContainsInlineScalarTsqlUdfs") => {
            AttrClass::Bool
        }

        (
            "OptimizerHardwareDependentProperties",
            "EstimatedAvailableMemoryGrant"
            | "EstimatedPagesCached"
            | "EstimatedAvailableDegreeOfParallelism"
            | "MaxCompileMemory"
            | "MaxQueryMemory",
        ) => AttrClass::Number,

        (
            "MemoryGrantInfo",
            "SerialRequiredMemory"
            | "SerialDesiredMemory"
            | "RequiredMemory"
            | "DesiredMemory"
            | "RequestedMemory"
            | "GrantedMemory"
            | "MaxUsedMemory"
            | "GrantWaitTime"
            | "LastRequestedMemory"
            | "InputMemoryGrant"
            | "OutputMemoryGrant"
            | "UsedMemoryGrant",
        ) => AttrClass::Number,
        ("MemoryGrantInfo", "IsMemoryGrantFeedbackAdjusted") => AttrClass::MemoryFeedback,
        ("MemoryGrantWarning", "GrantWarningKind") => AttrClass::Enum(redaction::MEMORY_GRANT_WARNINGS),
        ("MemoryGrantWarning", "RequestedMemory" | "GrantedMemory" | "MaxUsedMemory") => AttrClass::Number,
        ("MemoryFractions", "Input" | "Output") => AttrClass::Number,

        ("QueryTimeStats", "CpuTime" | "ElapsedTime" | "UdfCpuTime" | "UdfElapsedTime") => AttrClass::Number,
        ("ThreadStat", "Branches" | "UsedThreads" | "ReservedThreads") => AttrClass::Number,
        ("Wait", "WaitType") => AttrClass::Enum(WAIT_TYPES),
        ("Wait", "WaitTimeMs" | "WaitCount") => AttrClass::Number,

        (
            "StatementSetOptions",
            "ANSI_NULLS"
            | "ANSI_PADDING"
            | "ANSI_WARNINGS"
            | "ARITHABORT"
            | "CONCAT_NULL_YIELDS_NULL"
            | "NUMERIC_ROUNDABORT"
            | "QUOTED_IDENTIFIER",
        ) => AttrClass::Bool,

        ("RelOp", "PhysicalOp") => AttrClass::Enum(redaction::OPERATORS),
        ("RelOp", "LogicalOp") => AttrClass::Enum(redaction::LOGICAL_OPS),
        (
            "RelOp",
            "NodeId"
            | "EstimateRows"
            | "EstimateRowsWithoutRowGoal"
            | "EstimatedRowsRead"
            | "EstimateIO"
            | "EstimateCPU"
            | "AvgRowSize"
            | "EstimatedTotalSubtreeCost"
            | "TableCardinality"
            | "EstimateRebinds"
            | "EstimateRewinds"
            | "AdaptiveThresholdRows",
        ) => AttrClass::Number,
        ("RelOp", "Parallel" | "IsAdaptive" | "Partitioned") => AttrClass::Bool,
        ("RelOp", "EstimatedExecutionMode" | "ActualExecutionMode") => AttrClass::Enum(&["Batch", "Row"]),
        ("RelOp", "EstimatedJoinType") => AttrClass::Enum(ESTIMATED_JOIN_TYPES),

        ("IndexScan" | "TableScan" | "Update" | "Insert" | "Delete", attr) => match attr {
            "Ordered" | "ForceScan" | "ForceSeek" | "ForcedIndex" | "NoExpandHint" | "Lookup" | "DMLRequestSort" => {
                AttrClass::Bool
            }
            "ScanDirection" => AttrClass::Enum(&["BACKWARD", "FORWARD"]),
            "Storage" => AttrClass::Enum(redaction::STORAGE_KINDS),
            _ => AttrClass::Mask,
        },
        ("Prefix" | "StartRange" | "EndRange", "ScanType") => AttrClass::Enum(SCAN_TYPES),
        ("NestedLoops", "Optimized" | "WithOrderedPrefetch" | "WithUnorderedPrefetch") => AttrClass::Bool,
        ("Hash", "BitmapCreator") => AttrClass::Bool,
        ("Merge", "ManyToMany") => AttrClass::Bool,
        ("Parallelism", "PartitioningType") => AttrClass::Enum(PARTITIONING_TYPES),
        ("Parallelism", "StartupExpression") => AttrClass::Bool,
        ("Sort", "Distinct" | "DMLRequestSort") => AttrClass::Bool,
        ("Top", "RowCount" | "IsPercent" | "WithTies") => AttrClass::Bool,
        ("Aggregate", "AggType") => AttrClass::Enum(AGG_TYPES),
        ("Aggregate", "Distinct") => AttrClass::Bool,

        ("ScalarOperator", "ScalarString" | "ConstValue") => AttrClass::TextExpr,
        ("Const", "ConstValue") => AttrClass::TextExpr,
        ("Compare", "CompareOp") => AttrClass::Enum(COMPARE_OPS),
        ("Logical", "Operation") => AttrClass::Enum(LOGICAL_OPERATIONS),
        ("Convert", "DataType") => AttrClass::SqlType,
        ("Convert", "Length" | "Style") => AttrClass::Number,
        ("Convert", "Implicit") => AttrClass::Bool,
        ("Intrinsic", "FunctionName") => AttrClass::SqlIdent,
        ("UDF", "FunctionName") | ("StoredProc", "ProcName") => AttrClass::SqlIdentChain,

        (
            "RemoteQuery" | "RemoteScan" | "RemoteRange" | "RemoteModify" | "RemoteInsert" | "RemoteUpdate"
            | "RemoteDelete",
            attr,
        ) => match attr {
            "RemoteSource" => AttrClass::SqlIdent,
            "RemoteQuery" => AttrClass::TextSql,
            "RemoteObject" => AttrClass::TextExpr,
            _ => AttrClass::Mask,
        },

        ("Object", "Database") => AttrClass::SqlIdent,
        ("Object", "Server") => AttrClass::SqlIdent,
        ("Object", "Schema" | "Table" | "Index" | "Alias") => AttrClass::SqlIdent,
        ("Object", "IndexKind") => AttrClass::Enum(INDEX_KINDS),
        ("Object", "Storage") => AttrClass::Enum(redaction::STORAGE_KINDS),
        ("Object", "TableReferenceId") => AttrClass::SignedInt,
        ("Object", "Filtered") => AttrClass::Bool,
        ("Object", "CloneAccessScope") => AttrClass::Enum(CLONE_ACCESS_SCOPES),

        ("ColumnReference", "Database") => AttrClass::SqlIdent,
        ("ColumnReference", "Server") => AttrClass::SqlIdent,
        ("ColumnReference", "Schema" | "Table" | "Alias" | "Column") => AttrClass::SqlIdent,
        ("ColumnReference", "TableReferenceId") => AttrClass::SignedInt,
        ("ColumnReference", "ParameterDataType") => AttrClass::ParameterType,
        ("ColumnReference", "ParameterCompiledValue" | "ParameterRuntimeValue") => AttrClass::TextExpr,

        ("ParameterSensitivePredicate", "LowBoundary" | "HighBoundary") => AttrClass::Boundary,

        ("Warnings", "NoJoinPredicate") => AttrClass::Bool,
        ("PlanAffectingConvert", "ConvertIssue") => AttrClass::Enum(&["Cardinality Estimate", "Seek Plan"]),
        ("PlanAffectingConvert", "Expression") => AttrClass::TextExpr,
        ("SpillToTempDb", "SpillLevel" | "SpilledThreadCount") => AttrClass::Number,
        (
            "SortSpillDetails" | "HashSpillDetails" | "ExchangeSpillDetails",
            "GrantedMemoryKb" | "UsedMemoryKb" | "ReadsFromTempDb" | "WritesToTempDb",
        ) => AttrClass::Number,

        ("MissingIndexGroup", "Impact") => AttrClass::Number,
        ("MissingIndex", "Database") => AttrClass::SqlIdent,
        ("MissingIndex", "Schema" | "Table") => AttrClass::SqlIdent,
        ("ColumnGroup", "Usage") => AttrClass::Enum(&["EQUALITY", "INCLUDE", "INEQUALITY"]),
        ("Column", "ColumnId") => AttrClass::Number,
        ("Column", "Name") => AttrClass::SqlIdent,
        ("Column" | "OrderByColumn", "Ascending") => AttrClass::Bool,

        ("StatisticsInfo", "Database") => AttrClass::SqlIdent,
        ("StatisticsInfo", "Schema" | "Table" | "Statistics") => AttrClass::SqlIdent,
        ("StatisticsInfo", "ModificationCount" | "SamplingPercent") => AttrClass::Number,
        ("StatisticsInfo", "LastUpdate") => AttrClass::Timestamp,

        (
            "RunTimeCountersPerThread",
            "Thread"
            | "ActualRows"
            | "ActualRowsRead"
            | "ActualExecutions"
            | "ActualEndOfScans"
            | "ActualRebinds"
            | "ActualRewinds"
            | "ActualLogicalReads"
            | "ActualPhysicalReads"
            | "ActualReadAheads"
            | "ActualLobLogicalReads"
            | "ActualLobPhysicalReads"
            | "ActualLobReadAheads"
            | "ActualPageServerReads"
            | "ActualPageServerReadAheads"
            | "ActualLobPageServerReads"
            | "ActualLobPageServerReadAheads"
            | "ActualScans"
            | "ActualElapsedms"
            | "ActualCPUms"
            | "ActualLocallyAggregatedRows"
            | "Batches",
        ) => AttrClass::Number,

        _ => AttrClass::Mask,
    }
}

pub(super) fn is_showplan_root(tag: &str) -> bool {
    is_statement(tag)
        || matches!(
            tag,
            "ShowPlanXML"
                | "BatchSequence"
                | "Batch"
                | "Statements"
                | "QueryPlan"
                | "RelOp"
                | "ScalarOperator"
                | "Object"
                | "ColumnReference"
                | "ParameterList"
                | "UDF"
                | "StoredProc"
                | "MissingIndex"
                | "StatisticsInfo"
        )
}
