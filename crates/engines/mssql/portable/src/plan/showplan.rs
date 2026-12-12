//! XML Showplan document validation and allow-list, fail-closed redaction.

use std::collections::BTreeSet;
use std::ops::Range;

use culprit_model::GrammarProfile;
use culprit_model::plan::{
    MAX_PLAN_BYTES, is_iso_timestamp, is_scanner_identifier, sanitize_scanner_identifier_keep, sanitize_sql_type_name,
};
use culprit_model::sql::{redact_expression_for_grammar, redact_sql_for_grammar};

use super::parameter_types;
use super::redaction;
use super::xml::{MAX_DEPTH as MAX_XML_DEPTH, MAX_XML_ATTRS_PER_ELEMENT, MAX_XML_TOTAL_ATTRS};

/// The single XML namespace URI permitted on SQL Server Showplan documents.
pub const SHOWPLAN_NAMESPACE: &str = "http://schemas.microsoft.com/sqlserver/2004/07/showplan";

const FIXED_XML_DECL: &str = "<?xml version=\"1.0\"?>";

const ALLOWED_XML_ENCODINGS: &[&str] =
    &["ascii", "iso-8859-1", "us-ascii", "utf-8", "utf-16", "utf-16be", "utf-16le", "windows-1252"];

/// Typed reason Showplan XML redaction failed closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShowplanRedactionError {
    TooLarge,
    InvalidXmlDecl,
    DisallowedDeclaration,
    DisallowedNamespace,
    UnboundPrefix,
    DuplicateAttribute,
    TooDeep,
    TooManyAttributes,
    SplitTextElement,
    MalformedXml,
    NoMarkup,
}

#[derive(Clone, Copy)]
enum AttrClass {
    TextSql,
    TextExpr,
    Database,
    Server,
    Boundary,
    ParameterType,
    MemoryFeedback,
    SqlIdent,
    SqlIdentStripDb,
    SqlType,
    Number,
    SignedInt,
    Bool,
    HexHash,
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

fn classify_showplan_attr(element: &str, attr: &str) -> AttrClass {
    match (element, attr) {
        ("ShowPlanXML", "Version" | "Build") => AttrClass::Version,

        (
            "StmtSimple" | "StmtCond" | "StmtUseDb" | "StmtReceive" | "StmtCursor",
            "StatementText" | "ParameterizedText",
        ) => AttrClass::TextSql,
        (
            "StmtSimple" | "StmtCond" | "StmtUseDb" | "StmtReceive" | "StmtCursor",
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
            | "MIN_GRANT_PERCENT",
        ) => AttrClass::Number,
        ("StmtSimple" | "StmtCond" | "StmtUseDb" | "StmtReceive" | "StmtCursor", "StatementType") => {
            AttrClass::Enum(STATEMENT_TYPES)
        }
        ("StmtSimple" | "StmtCond" | "StmtUseDb" | "StmtReceive" | "StmtCursor", "StatementOptmLevel") => {
            AttrClass::Enum(&["FULL", "TRIVIAL"])
        }
        ("StmtSimple" | "StmtCond" | "StmtUseDb" | "StmtReceive" | "StmtCursor", "StatementOptmEarlyAbortReason") => {
            AttrClass::Enum(redaction::EARLY_ABORT_REASONS)
        }
        (
            "StmtSimple" | "StmtCond" | "StmtUseDb" | "StmtReceive" | "StmtCursor",
            "QueryHash" | "QueryPlanHash" | "StatementSqlHandle" | "BatchSqlHandle",
        ) => AttrClass::HexHash,
        (
            "StmtSimple" | "StmtCond" | "StmtUseDb" | "StmtReceive" | "StmtCursor",
            "RetrievedFromCache" | "SecurityPolicyApplied" | "BatchModeOnRowStoreUsed" | "ContainsInlineScalarTsqlUdfs",
        ) => AttrClass::Bool,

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

        (
            "IndexScan" | "TableScan" | "Update" | "Insert" | "Delete",
            "Ordered" | "ForceScan" | "ForceSeek" | "ForcedIndex" | "NoExpandHint" | "Lookup" | "DMLRequestSort",
        ) => AttrClass::Bool,
        ("IndexScan" | "TableScan" | "Update" | "Insert" | "Delete", "ScanDirection") => {
            AttrClass::Enum(&["BACKWARD", "FORWARD"])
        }
        ("IndexScan" | "TableScan" | "Update" | "Insert" | "Delete", "Storage") => {
            AttrClass::Enum(redaction::STORAGE_KINDS)
        }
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
        ("UDF", "FunctionName") | ("StoredProc", "ProcName") => AttrClass::SqlIdentStripDb,

        (
            "RemoteQuery" | "RemoteScan" | "RemoteRange" | "RemoteModify" | "RemoteInsert" | "RemoteUpdate"
            | "RemoteDelete",
            "RemoteSource",
        ) => AttrClass::Server,
        (
            "RemoteQuery" | "RemoteScan" | "RemoteRange" | "RemoteModify" | "RemoteInsert" | "RemoteUpdate"
            | "RemoteDelete",
            "RemoteQuery",
        ) => AttrClass::TextSql,
        (
            "RemoteQuery" | "RemoteScan" | "RemoteRange" | "RemoteModify" | "RemoteInsert" | "RemoteUpdate"
            | "RemoteDelete",
            "RemoteObject",
        ) => AttrClass::TextExpr,

        ("Object", "Database") => AttrClass::Database,
        ("Object", "Server") => AttrClass::Server,
        ("Object", "Schema" | "Table" | "Index" | "Alias") => AttrClass::SqlIdent,
        ("Object", "IndexKind") => AttrClass::Enum(INDEX_KINDS),
        ("Object", "Storage") => AttrClass::Enum(redaction::STORAGE_KINDS),
        ("Object", "TableReferenceId") => AttrClass::SignedInt,
        ("Object", "Filtered") => AttrClass::Bool,
        ("Object", "CloneAccessScope") => AttrClass::Enum(CLONE_ACCESS_SCOPES),

        ("ColumnReference", "Database") => AttrClass::Database,
        ("ColumnReference", "Server") => AttrClass::Server,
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
        ("MissingIndex", "Database") => AttrClass::Database,
        ("MissingIndex", "Schema" | "Table") => AttrClass::SqlIdent,
        ("ColumnGroup", "Usage") => AttrClass::Enum(&["EQUALITY", "INCLUDE", "INEQUALITY"]),
        ("Column", "ColumnId") => AttrClass::Number,
        ("Column", "Name") => AttrClass::SqlIdent,
        ("Column" | "OrderByColumn", "Ascending") => AttrClass::Bool,

        ("StatisticsInfo", "Database") => AttrClass::Database,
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

pub static REDACTION: culprit_model::XmlPlanRedaction = culprit_model::XmlPlanRedaction {
    contains_markup: |raw| {
        ["<ShowPlanXML", "/>", "</", "<!--", "<![CDATA[", "<?xml"].into_iter().any(|marker| raw.contains(marker))
    },
    redact: redact_showplan,
    is_document: is_showplan_xml_document,
};

/// True iff `xml` is a well-formed, DTD-free, PI-free XML 1.0 document bounded by `MAX_XML_DEPTH` and
/// attribute limits whose single root element has local name `"ShowPlanXML"` and uses only the Showplan namespace.
pub fn is_showplan_xml_document(xml: &str) -> bool {
    if xml.len() > MAX_PLAN_BYTES {
        return false;
    }
    let Ok(decl_end) = parse_optional_xml_decl(xml) else { return false };
    let offset = decl_end.unwrap_or(0);
    let mut scanner = XmlScanner::new(&xml[offset..], MAX_XML_DEPTH, true);
    scanner.scan(None, false, |_| {}).is_ok() && scanner.root_local_name == Some("ShowPlanXML")
}

#[doc(hidden)]
pub fn test_xml_attribute(xml: &str, element: &str, attr_name: &str) -> Option<String> {
    let decl_end = parse_optional_xml_decl(xml).ok()?;
    let offset = decl_end.unwrap_or(0);
    let mut scanner = XmlScanner::new(&xml[offset..], MAX_XML_DEPTH, false);
    scanner.inspect = true;
    scanner.scan(None, false, |_| {}).ok()?;
    scanner.observed_attrs.into_iter().find(|(el, name, _)| *el == element && *name == attr_name).map(|(_, _, val)| val)
}

#[doc(hidden)]
pub fn test_xml_element_text(xml: &str, element: &str) -> Option<String> {
    let decl_end = parse_optional_xml_decl(xml).ok()?;
    let offset = decl_end.unwrap_or(0);
    let mut scanner = XmlScanner::new(&xml[offset..], MAX_XML_DEPTH, false);
    scanner.inspect = true;
    scanner.scan(None, false, |_| {}).ok()?;
    scanner.observed_texts.into_iter().find(|(el, _)| *el == element).map(|(_, val)| val)
}

/// Redact a Showplan XML document or fragment, returning a typed error on any structural,
/// namespace, declaration, split-text, or resource-cap refusal.
pub fn try_redact_showplan(xml: &str, grammar: &GrammarProfile) -> Result<String, ShowplanRedactionError> {
    if xml.len() > MAX_PLAN_BYTES {
        return Err(ShowplanRedactionError::TooLarge);
    }
    let decl_end = parse_optional_xml_decl(xml)?;
    let offset = decl_end.unwrap_or(0);
    // Fragment mode matches wrapping inside `<culprit>...</culprit>`, leaving `MAX_XML_DEPTH - 1` inner levels.
    let mut scanner = XmlScanner::new(&xml[offset..], MAX_XML_DEPTH - 1, false);
    let mut replacements = scanner.scan(Some(grammar), false, |_| {})?;
    if !scanner.saw_markup {
        return Err(ShowplanRedactionError::NoMarkup);
    }
    replacements.sort_by_key(|(range, _)| range.start);
    let mut out = String::with_capacity(xml.len().min(MAX_PLAN_BYTES) + FIXED_XML_DECL.len());
    if decl_end.is_some() {
        out.push_str(FIXED_XML_DECL);
    }
    let mut copied = offset;
    for (range, replacement) in replacements {
        let start = range.start + offset;
        let end = range.end + offset;
        out.push_str(&xml[copied..start]);
        out.push_str(&replacement);
        copied = end;
    }
    out.push_str(&xml[copied..]);
    Ok(out)
}

pub fn redact_showplan(xml: &str, grammar: &GrammarProfile) -> String {
    try_redact_showplan(xml, grammar).unwrap_or_else(|_| redaction_failed())
}

pub fn redaction_failed() -> String {
    culprit_model::XmlPlanRedaction::WITHHELD.into()
}

/// Parse an optional XML 1.0 declaration strictly at byte 0 (after an optional UTF-8 BOM).
/// Returns `Ok(Some(end_byte_offset))` if a valid declaration was present, `Ok(None)` if absent,
/// and `Err(InvalidXmlDecl)` if a declaration prefix is malformed or uses unexpected attributes/values.
fn parse_optional_xml_decl(xml: &str) -> Result<Option<usize>, ShowplanRedactionError> {
    let without_bom = xml.strip_prefix('\u{feff}').unwrap_or(xml);
    let bom_len = xml.len() - without_bom.len();
    let Some(after_xml) = without_bom.strip_prefix("<?xml") else {
        return Ok(None);
    };
    if !after_xml.starts_with(is_xml_whitespace) {
        return Err(ShowplanRedactionError::InvalidXmlDecl);
    }
    let mut pos = 5usize;
    let mut stage = 0u8; // 0 = expect version, 1 = optional encoding/standalone, 2 = optional standalone, 3 = expect ?>
    loop {
        let before_ws = pos;
        pos += without_bom[pos..].chars().take_while(|c| is_xml_whitespace(*c)).map(char::len_utf8).sum::<usize>();
        let rest = &without_bom[pos..];
        if rest.starts_with("?>") {
            if stage == 0 {
                return Err(ShowplanRedactionError::InvalidXmlDecl);
            }
            return Ok(Some(bom_len + pos + 2));
        }
        if pos == before_ws {
            return Err(ShowplanRedactionError::InvalidXmlDecl);
        }
        let (attr_name, next_pos) = parse_xml_name(rest).ok_or(ShowplanRedactionError::InvalidXmlDecl)?;
        pos += next_pos;
        pos += without_bom[pos..].chars().take_while(|c| is_xml_whitespace(*c)).map(char::len_utf8).sum::<usize>();
        if !without_bom[pos..].starts_with('=') {
            return Err(ShowplanRedactionError::InvalidXmlDecl);
        }
        pos += 1;
        pos += without_bom[pos..].chars().take_while(|c| is_xml_whitespace(*c)).map(char::len_utf8).sum::<usize>();
        let quote = without_bom[pos..]
            .chars()
            .next()
            .filter(|c| matches!(c, '"' | '\''))
            .ok_or(ShowplanRedactionError::InvalidXmlDecl)?;
        pos += 1;
        let (decoded, _, consumed) =
            decode_attr_value(&without_bom[pos..], quote).ok_or(ShowplanRedactionError::InvalidXmlDecl)?;
        pos += consumed;
        match (stage, attr_name) {
            (0, "version") if decoded == "1.0" => stage = 1,
            (1, "encoding") if ALLOWED_XML_ENCODINGS.iter().any(|enc| enc.eq_ignore_ascii_case(&decoded)) => {
                stage = 2;
            }
            (1 | 2, "standalone") if matches!(decoded.as_str(), "yes" | "no") => stage = 3,
            _ => return Err(ShowplanRedactionError::InvalidXmlDecl),
        }
    }
}

pub(super) enum Element<'a> {
    Start { tag: &'a str, position: usize, statement_cost: f64 },
    End,
}

pub(super) fn walk_document<'a>(xml: &'a str, visit: impl FnMut(Element<'a>)) -> Option<()> {
    if xml.len() > MAX_PLAN_BYTES {
        return None;
    }
    let decl_end = parse_optional_xml_decl(xml).ok()?;
    let offset = decl_end.unwrap_or(0);
    let mut scanner = XmlScanner::new(&xml[offset..], MAX_XML_DEPTH, true);
    scanner.scan(None, true, visit).ok().map(|_| ())
}

struct StackFrame<'a> {
    tag: &'a str,
    ns_bindings: usize,
    has_non_ws_text: bool,
    saw_child_or_comment: bool,
}

struct PendingText {
    start: usize,
    end: usize,
    decoded: String,
    has_cdata: bool,
}

struct ParsedAttr<'a> {
    name: &'a str,
    decoded: String,
    val_range: Range<usize>,
}

struct XmlScanner<'a> {
    input: &'a str,
    max_depth: usize,
    strict_document: bool,
    root_count: usize,
    root_local_name: Option<&'a str>,
    saw_markup: bool,
    total_attrs: usize,
    inspect: bool,
    observed_attrs: Vec<(&'a str, &'a str, String)>,
    observed_texts: Vec<(&'a str, String)>,
}

impl<'a> XmlScanner<'a> {
    fn new(input: &'a str, max_depth: usize, strict_document: bool) -> Self {
        Self {
            input,
            max_depth,
            strict_document,
            root_count: 0,
            root_local_name: None,
            saw_markup: false,
            total_attrs: 0,
            inspect: false,
            observed_attrs: Vec::new(),
            observed_texts: Vec::new(),
        }
    }

    fn flush_text(
        &mut self,
        pending: &mut Option<PendingText>,
        stack: &mut [StackFrame<'a>],
        grammar: Option<&GrammarProfile>,
        replacements: &mut Vec<(Range<usize>, String)>,
    ) -> Result<(), ShowplanRedactionError> {
        let Some(run) = pending.take() else { return Ok(()) };
        let non_ws = !run.decoded.chars().all(is_xml_whitespace);
        if stack.is_empty() && (non_ws || run.has_cdata) && (self.strict_document || grammar.is_some()) {
            return Err(ShowplanRedactionError::MalformedXml);
        }
        if self.inspect
            && (non_ws || run.has_cdata)
            && let Some(frame) = stack.last()
        {
            self.observed_texts.push((local_xml_name(frame.tag), run.decoded.clone()));
        }
        if grammar.is_some() && (non_ws || run.has_cdata) {
            if let Some(frame) = stack.last_mut() {
                if non_ws && frame.saw_child_or_comment {
                    return Err(ShowplanRedactionError::SplitTextElement);
                }
                if non_ws {
                    frame.has_non_ws_text = true;
                }
            }
            // Showplan declares SQL in typed attributes. No element body is an admitted
            // statement, even if its text or CDATA happens to start with a SQL verb.
            let replacement = if non_ws { "…".into() } else { xml_escape(&run.decoded) };
            replacements.push((run.start..run.end, replacement));
        }
        Ok(())
    }

    fn scan(
        &mut self,
        grammar: Option<&GrammarProfile>,
        permit_processing_instructions: bool,
        mut visit: impl FnMut(Element<'a>),
    ) -> Result<Vec<(Range<usize>, String)>, ShowplanRedactionError> {
        let mut pos = 0usize;
        let mut stack: Vec<StackFrame<'a>> = Vec::new();
        let mut ns_stack: Vec<(Option<&'a str>, &'static str)> = Vec::new();
        let mut replacements = Vec::new();
        let mut pending_text: Option<PendingText> = None;
        let s = self.input;

        while pos < s.len() {
            if s[pos..].starts_with('<') {
                let rest = &s[pos..];
                if let Some(after_open) = rest.strip_prefix("<![CDATA[") {
                    if stack.is_empty() && (self.strict_document || grammar.is_some()) {
                        return Err(ShowplanRedactionError::MalformedXml);
                    }
                    let end_rel = after_open.find("]]>").ok_or(ShowplanRedactionError::MalformedXml)?;
                    let raw_cdata = &after_open[..end_rel];
                    if !raw_cdata.chars().all(is_xml_char) {
                        return Err(ShowplanRedactionError::MalformedXml);
                    }
                    let end = pos + 9 + end_rel + 3;
                    let decoded = normalize_text_newlines(raw_cdata);
                    match &mut pending_text {
                        Some(run) => {
                            run.end = end;
                            run.decoded.push_str(&decoded);
                            run.has_cdata = true;
                        }
                        None => {
                            pending_text = Some(PendingText { start: pos, end, decoded, has_cdata: true });
                        }
                    }
                    pos = end;
                    continue;
                }

                self.flush_text(&mut pending_text, &mut stack, grammar, &mut replacements)?;

                if let Some(after_open) = rest.strip_prefix("<!--") {
                    let end_rel = after_open.find("-->").ok_or(ShowplanRedactionError::MalformedXml)?;
                    let body = &after_open[..end_rel];
                    if body.contains("--") || body.ends_with('-') || !body.chars().all(is_xml_char) {
                        return Err(ShowplanRedactionError::MalformedXml);
                    }
                    let end = pos + 4 + end_rel + 3;
                    if grammar.is_some() {
                        if let Some(frame) = stack.last_mut() {
                            if frame.has_non_ws_text {
                                return Err(ShowplanRedactionError::SplitTextElement);
                            }
                            frame.saw_child_or_comment = true;
                        }
                        replacements.push((pos..end, "<!-- … -->".to_string()));
                    }
                    pos = end;
                } else if rest.starts_with("<?xml") {
                    return Err(ShowplanRedactionError::InvalidXmlDecl);
                } else if permit_processing_instructions && let Some(body) = rest.strip_prefix("<?") {
                    pos += 2 + body.find("?>").ok_or(ShowplanRedactionError::MalformedXml)? + 2;
                } else if rest.starts_with("<?") || rest.starts_with("<!") {
                    return Err(ShowplanRedactionError::DisallowedDeclaration);
                } else if let Some(after_close) = rest.strip_prefix("</") {
                    let (tag, name_len) = parse_xml_name(after_close).ok_or(ShowplanRedactionError::MalformedXml)?;
                    let mut p = pos + 2 + name_len;
                    p += s[p..].chars().take_while(|c| is_xml_whitespace(*c)).map(char::len_utf8).sum::<usize>();
                    let frame = stack.pop().ok_or(ShowplanRedactionError::MalformedXml)?;
                    if !s[p..].starts_with('>') || frame.tag != tag {
                        return Err(ShowplanRedactionError::MalformedXml);
                    }
                    let new_ns_len = ns_stack.len().saturating_sub(frame.ns_bindings);
                    ns_stack.truncate(new_ns_len);
                    pos = p + 1;
                    visit(Element::End);
                } else {
                    let (tag, name_len) = parse_xml_name(&rest[1..]).ok_or(ShowplanRedactionError::MalformedXml)?;
                    if stack.len() >= self.max_depth {
                        return Err(ShowplanRedactionError::TooDeep);
                    }
                    if grammar.is_some()
                        && let Some(parent) = stack.last_mut()
                    {
                        if parent.has_non_ws_text {
                            return Err(ShowplanRedactionError::SplitTextElement);
                        }
                        parent.saw_child_or_comment = true;
                    }
                    if stack.is_empty() {
                        // Captures also contain standalone statements and operator fragments.
                        // Validate every sibling before admitting it as a Showplan root.
                        if grammar.is_some() && !is_showplan_root(local_xml_name(tag)) {
                            return Err(ShowplanRedactionError::MalformedXml);
                        }
                        self.root_count += 1;
                        if self.strict_document && self.root_count > 1 {
                            return Err(ShowplanRedactionError::MalformedXml);
                        }
                        if self.root_local_name.is_none() {
                            self.root_local_name = Some(local_xml_name(tag));
                        }
                    }
                    self.saw_markup = true;
                    let mut p = pos + 1 + name_len;
                    let mut seen_raw_attrs = BTreeSet::new();
                    let mut parsed_attrs = Vec::new();
                    let position = pos;
                    let self_closing;
                    loop {
                        let ws_bytes: usize =
                            s[p..].chars().take_while(|c| is_xml_whitespace(*c)).map(char::len_utf8).sum();
                        p += ws_bytes;
                        if s[p..].starts_with("/>") {
                            pos = p + 2;
                            self_closing = true;
                            break;
                        }
                        if s[p..].starts_with('>') {
                            pos = p + 1;
                            self_closing = false;
                            break;
                        }
                        if ws_bytes == 0 {
                            return Err(ShowplanRedactionError::MalformedXml);
                        }
                        let (attr_name, attr_len) =
                            parse_xml_name(&s[p..]).ok_or(ShowplanRedactionError::MalformedXml)?;
                        if !seen_raw_attrs.insert(attr_name) {
                            return Err(ShowplanRedactionError::DuplicateAttribute);
                        }
                        if parsed_attrs.len() >= MAX_XML_ATTRS_PER_ELEMENT || self.total_attrs >= MAX_XML_TOTAL_ATTRS {
                            return Err(ShowplanRedactionError::TooManyAttributes);
                        }
                        self.total_attrs += 1;
                        p += attr_len;
                        p += s[p..].chars().take_while(|c| is_xml_whitespace(*c)).map(char::len_utf8).sum::<usize>();
                        if !s[p..].starts_with('=') {
                            return Err(ShowplanRedactionError::MalformedXml);
                        }
                        p += 1;
                        p += s[p..].chars().take_while(|c| is_xml_whitespace(*c)).map(char::len_utf8).sum::<usize>();
                        let quote = s[p..]
                            .chars()
                            .next()
                            .filter(|c| matches!(c, '"' | '\''))
                            .ok_or(ShowplanRedactionError::MalformedXml)?;
                        p += 1;
                        let val_start = p;
                        let (decoded, inner_len, consumed) =
                            decode_attr_value(&s[p..], quote).ok_or(ShowplanRedactionError::MalformedXml)?;
                        let val_end = val_start + inner_len;
                        p += consumed;
                        parsed_attrs.push(ParsedAttr { name: attr_name, decoded, val_range: val_start..val_end });
                    }

                    // 1. Validate and apply namespace declarations on this start tag before resolving prefixes.
                    let mut ns_bindings = 0usize;
                    for attr in &parsed_attrs {
                        if attr.name == "xmlns" {
                            if attr.decoded != SHOWPLAN_NAMESPACE {
                                return Err(ShowplanRedactionError::DisallowedNamespace);
                            }
                            ns_stack.push((None, SHOWPLAN_NAMESPACE));
                            ns_bindings += 1;
                        } else if let Some(prefix) = attr.name.strip_prefix("xmlns:") {
                            if prefix.is_empty()
                                || matches!(prefix, "xml" | "xmlns")
                                || attr.decoded != SHOWPLAN_NAMESPACE
                            {
                                return Err(ShowplanRedactionError::DisallowedNamespace);
                            }
                            ns_stack.push((Some(prefix), SHOWPLAN_NAMESPACE));
                            ns_bindings += 1;
                        }
                    }

                    // 2. Validate element prefix binding.
                    if let Some((prefix, _)) = split_xml_qname(tag)
                        && lookup_ns(&ns_stack, prefix).is_none()
                    {
                        return Err(ShowplanRedactionError::UnboundPrefix);
                    }

                    // 3. Deduplicate attributes by resolved `(namespace_uri, local_name)` and redact.
                    let local_tag = local_xml_name(tag);
                    let mut seen_resolved = BTreeSet::new();
                    let mut statement_cost = 0.0;
                    for attr in parsed_attrs {
                        if attr.name == "xmlns" || attr.name.starts_with("xmlns:") {
                            continue;
                        }
                        let (resolved_ns, local_attr) = match split_xml_qname(attr.name) {
                            Some((prefix, local)) => {
                                let uri = lookup_ns(&ns_stack, prefix).ok_or(ShowplanRedactionError::UnboundPrefix)?;
                                (Some(uri), local)
                            }
                            None => (None, attr.name),
                        };
                        if !seen_resolved.insert((resolved_ns, local_attr)) {
                            return Err(ShowplanRedactionError::DuplicateAttribute);
                        }
                        if self.inspect {
                            self.observed_attrs.push((local_tag, local_attr, attr.decoded.clone()));
                        }
                        if matches!(local_tag, "StmtSimple" | "StmtCond") && local_attr == "StatementSubTreeCost" {
                            statement_cost = attr.decoded.parse().unwrap_or(0.0);
                        }
                        let Some(grammar) = grammar else { continue };
                        if let Some(replacement) = redact_attr_value(local_tag, local_attr, &attr.decoded, grammar) {
                            replacements.push((attr.val_range, replacement));
                        }
                    }

                    if self_closing {
                        let new_ns_len = ns_stack.len().saturating_sub(ns_bindings);
                        ns_stack.truncate(new_ns_len);
                        visit(Element::Start { tag: local_tag, position, statement_cost });
                        visit(Element::End);
                    } else {
                        stack.push(StackFrame {
                            tag,
                            ns_bindings,
                            has_non_ws_text: false,
                            saw_child_or_comment: false,
                        });
                        visit(Element::Start { tag: local_tag, position, statement_cost });
                    }
                }
            } else {
                let next_lt = s[pos..].find('<').map_or(s.len(), |rel| pos + rel);
                let raw_text = &s[pos..next_lt];
                if raw_text.contains("]]>") {
                    return Err(ShowplanRedactionError::MalformedXml);
                }
                let decoded = decode_text_node(raw_text).ok_or(ShowplanRedactionError::MalformedXml)?;
                match &mut pending_text {
                    Some(run) => {
                        run.end = next_lt;
                        run.decoded.push_str(&decoded);
                    }
                    None => {
                        pending_text = Some(PendingText { start: pos, end: next_lt, decoded, has_cdata: false });
                    }
                }
                pos = next_lt;
            }
        }

        self.flush_text(&mut pending_text, &mut stack, grammar, &mut replacements)?;

        if !stack.is_empty() || (self.strict_document && self.root_count != 1) {
            return Err(ShowplanRedactionError::MalformedXml);
        }
        Ok(replacements)
    }
}

fn lookup_ns(ns_stack: &[(Option<&str>, &'static str)], prefix: &str) -> Option<&'static str> {
    ns_stack.iter().rev().find_map(|(bound, uri)| (*bound == Some(prefix)).then_some(*uri))
}

fn split_xml_qname(name: &str) -> Option<(&str, &str)> {
    name.split_once(':')
}

fn is_showplan_root(tag: &str) -> bool {
    matches!(
        tag,
        "ShowPlanXML"
            | "BatchSequence"
            | "Batch"
            | "Statements"
            | "StmtSimple"
            | "StmtCond"
            | "StmtUseDb"
            | "StmtReceive"
            | "StmtCursor"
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

fn redact_attr_value(element: &str, attr: &str, decoded: &str, grammar: &GrammarProfile) -> Option<String> {
    match classify_showplan_attr(element, attr) {
        AttrClass::Database => Some(culprit_model::SensitiveKind::DatabaseName.sql_placeholder().to_string()),
        AttrClass::Server => Some(culprit_model::SensitiveKind::HostEndpoint.sql_placeholder().to_string()),
        AttrClass::Boundary => Some("?".to_string()),
        AttrClass::ParameterType => Some(xml_escape(parameter_types::redact(decoded).as_deref().unwrap_or("…"))),
        AttrClass::TextSql => Some(xml_escape(&redact_sql_for_grammar(decoded, grammar))),
        AttrClass::TextExpr => Some(xml_escape(&redact_expression_for_grammar(decoded, grammar))),
        AttrClass::SqlIdent => {
            if is_valid_showplan_ident(decoded, grammar) {
                None
            } else {
                Some("…".to_string())
            }
        }
        AttrClass::SqlIdentStripDb => match sanitize_scanner_identifier_keep(
            decoded,
            grammar,
            4,
            usize::from(crate::profile::PROFILE.plan.plan_ident_keep_parts),
            false,
        ) {
            Some(clean) if clean == decoded => None,
            Some(clean) => Some(xml_escape(&clean)),
            None => Some("…".to_string()),
        },
        AttrClass::SqlType => match sanitize_sql_type_name(decoded, grammar, true) {
            Some(clean) if clean == decoded => None,
            Some(clean) => Some(xml_escape(&clean)),
            None => Some("…".to_string()),
        },
        AttrClass::Number => (!is_nonnegative_number(decoded)).then(|| "…".to_string()),
        AttrClass::SignedInt => {
            decoded.parse::<i64>().ok().is_none_or(|n| n.to_string() != decoded).then(|| "…".to_string())
        }
        AttrClass::Bool => {
            (!matches!(decoded.trim(), "0" | "1" | "true" | "false" | "TRUE" | "FALSE")).then(|| "…".to_string())
        }
        AttrClass::HexHash => (!is_showplan_hex(decoded)).then(|| "…".to_string()),
        AttrClass::Version => (!is_dotted_version(decoded)).then(|| "…".to_string()),
        AttrClass::Timestamp => (!is_iso_timestamp(decoded)).then(|| "…".to_string()),
        AttrClass::MemoryFeedback => match redaction::memory_feedback_state(decoded) {
            None => Some(String::new()),
            Some(culprit_model::plan_facts::PlanMemoryGrantFeedbackState::Unrecognized) => Some("…".to_string()),
            Some(_) => None,
        },
        AttrClass::Enum(allowed) => {
            (!allowed.iter().any(|candidate| candidate.eq_ignore_ascii_case(decoded.trim()))).then(|| "…".to_string())
        }
        AttrClass::Mask => Some("…".to_string()),
    }
}

fn is_valid_showplan_ident(decoded: &str, grammar: &GrammarProfile) -> bool {
    // One quoted-identifier rule. A token this grammar accepts as a closed quote is already decided.
    if grammar.is_valid_quoted_identifier_token(decoded) {
        return true;
    }
    is_scanner_identifier(decoded, grammar, 1, true)
}

fn is_nonnegative_number(s: &str) -> bool {
    let v = s.trim();
    if v.is_empty() || v.len() > 64 {
        return false;
    }
    let b = v.as_bytes();
    let mut i = 0;
    let int_start = i;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    if i == int_start {
        return false;
    }
    if i < b.len() && b[i] == b'.' {
        i += 1;
        let frac_start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == frac_start {
            return false;
        }
    }
    if i < b.len() && matches!(b[i], b'e' | b'E') {
        i += 1;
        if i < b.len() && matches!(b[i], b'+' | b'-') {
            i += 1;
        }
        let exp_start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == exp_start || i - exp_start > 4 {
            return false;
        }
    }
    i == b.len() && v.parse::<f64>().is_ok_and(f64::is_finite)
}

fn is_showplan_hex(s: &str) -> bool {
    let Some(hex) = s.trim().strip_prefix("0x").or_else(|| s.trim().strip_prefix("0X")) else {
        return false;
    };
    (8..=128).contains(&hex.len()) && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_dotted_version(s: &str) -> bool {
    let parts: Vec<&str> = s.trim().split('.').collect();
    (2..=4).contains(&parts.len())
        && parts.iter().all(|p| !p.is_empty() && p.len() <= 8 && p.bytes().all(|b| b.is_ascii_digit()))
}

fn local_xml_name(name: &str) -> &str {
    name.rsplit_once(':').map_or(name, |(_, local)| local)
}

fn is_xml_whitespace(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

fn is_xml_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..='\u{10FFFF}')
}

fn is_name_start_char(c: char) -> bool {
    matches!(
        c,
        ':'
            | 'A'..='Z'
            | '_'
            | 'a'..='z'
            | '\u{C0}'..='\u{D6}'
            | '\u{D8}'..='\u{F6}'
            | '\u{F8}'..='\u{2FF}'
            | '\u{370}'..='\u{37D}'
            | '\u{37F}'..='\u{1FFF}'
            | '\u{200C}'..='\u{200D}'
            | '\u{2070}'..='\u{218F}'
            | '\u{2C00}'..='\u{2FEF}'
            | '\u{3001}'..='\u{D7FF}'
            | '\u{F900}'..='\u{FDCF}'
            | '\u{FDF0}'..='\u{FFFD}'
            | '\u{10000}'..='\u{EFFFF}'
    )
}

fn is_name_char(c: char) -> bool {
    is_name_start_char(c)
        || matches!(c, '-' | '.' | '0'..='9' | '\u{B7}' | '\u{0300}'..='\u{036F}' | '\u{203F}'..='\u{2040}')
}

fn parse_xml_name(s: &str) -> Option<(&str, usize)> {
    let mut chars = s.chars();
    let first = chars.next().filter(|c| is_name_start_char(*c))?;
    let rest_bytes: usize = chars.take_while(|c| is_name_char(*c)).map(char::len_utf8).sum();
    let len = first.len_utf8() + rest_bytes;
    let name = &s[..len];
    if name.starts_with(':') || name.ends_with(':') || name.matches(':').count() > 1 {
        return None;
    }
    Some((name, len))
}

fn decode_entity(s: &str) -> Option<(char, usize)> {
    let semi = s.find(';')?;
    let body = &s[..semi];
    let ch = match body {
        "lt" => '<',
        "gt" => '>',
        "amp" => '&',
        "apos" => '\'',
        "quot" => '"',
        _ if body.starts_with("#x") => {
            let hex = &body[2..];
            if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            let code = u32::from_str_radix(hex, 16).ok()?;
            char::from_u32(code).filter(|c| is_xml_char(*c))?
        }
        _ if body.starts_with('#') => {
            let dec = &body[1..];
            if dec.is_empty() || !dec.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let code = dec.parse::<u32>().ok()?;
            char::from_u32(code).filter(|c| is_xml_char(*c))?
        }
        _ => return None,
    };
    Some((ch, semi + 1))
}

/// Returns `(decoded_value, inner_byte_len, consumed_including_closing_quote)`.
fn decode_attr_value(s: &str, quote: char) -> Option<(String, usize, usize)> {
    let mut out = String::new();
    let mut i = 0usize;
    while i < s.len() {
        let rest = &s[i..];
        let ch = rest.chars().next()?;
        if ch == quote {
            return Some((out, i, i + ch.len_utf8()));
        }
        if ch == '<' {
            return None;
        }
        if ch == '&' {
            let (decoded, used) = decode_entity(&rest[1..])?;
            out.push(decoded);
            i += 1 + used;
        } else if rest.starts_with("\r\n") {
            out.push(' ');
            i += 2;
        } else if matches!(ch, '\r' | '\n' | '\t') {
            out.push(' ');
            i += 1;
        } else if is_xml_char(ch) {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            return None;
        }
    }
    None
}

fn decode_text_node(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    while i < s.len() {
        let rest = &s[i..];
        let ch = rest.chars().next()?;
        if ch == '&' {
            let (decoded, used) = decode_entity(&rest[1..])?;
            out.push(decoded);
            i += 1 + used;
        } else if rest.starts_with("\r\n") {
            out.push('\n');
            i += 2;
        } else if ch == '\r' {
            out.push('\n');
            i += 1;
        } else if is_xml_char(ch) {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            return None;
        }
    }
    Some(out)
}

fn normalize_text_newlines(s: &str) -> String {
    s.replace("\r\n", "\n").replace('\r', "\n")
}

fn xml_escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&apos;"),
            // XML normalizes literal attribute whitespace. References preserve the decoded characters on every read.
            '\t' => escaped.push_str("&#x9;"),
            '\n' => escaped.push_str("&#xA;"),
            '\r' => escaped.push_str("&#xD;"),
            other => escaped.push(other),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn try_redact_showplan_returns_typed_errors_for_every_refusal_category() {
        let grammar = &crate::GRAMMAR;
        assert_eq!(
            try_redact_showplan(r#"<?xml version="1.0" encoding="SECRET"?><ShowPlanXML/>"#, grammar),
            Err(ShowplanRedactionError::InvalidXmlDecl)
        );
        assert_eq!(
            try_redact_showplan(r#"<!DOCTYPE ShowPlanXML><ShowPlanXML/>"#, grammar),
            Err(ShowplanRedactionError::DisallowedDeclaration)
        );
        assert_eq!(
            try_redact_showplan(r#"<ShowPlanXML xmlns:p="http://x.invalid/SECRET"/>"#, grammar),
            Err(ShowplanRedactionError::DisallowedNamespace)
        );
        assert_eq!(
            try_redact_showplan(r#"<ShowPlanXML><Const x:Name="SECRET"/></ShowPlanXML>"#, grammar),
            Err(ShowplanRedactionError::UnboundPrefix)
        );
        assert_eq!(
            try_redact_showplan(
                r#"<ShowPlanXML xmlns:a="http://schemas.microsoft.com/sqlserver/2004/07/showplan" xmlns:b="http://schemas.microsoft.com/sqlserver/2004/07/showplan" a:Version="1.0" b:Version="2.0"/>"#,
                grammar,
            ),
            Err(ShowplanRedactionError::DuplicateAttribute)
        );
        assert_eq!(
            try_redact_showplan("<StmtSimple>SELECT 'a <!-- c -->SECRET'</StmtSimple>", grammar),
            Err(ShowplanRedactionError::SplitTextElement)
        );
        assert_eq!(
            try_redact_showplan("<ShowPlanXML/>SELECT 'a <!-- c -->SECRET_CANARY'", grammar),
            Err(ShowplanRedactionError::MalformedXml)
        );
        assert_eq!(
            try_redact_showplan("<ShowPlanXML/><![CDATA[SECRET_TOP_CDATA]]>", grammar),
            Err(ShowplanRedactionError::MalformedXml)
        );
        assert_eq!(
            try_redact_showplan("<!-- Culprit could not safely redact this XML plan. -->", grammar),
            Err(ShowplanRedactionError::NoMarkup),
            "a comment with no element is not a showplan, so the failure marker stays a refusal"
        );
        assert_eq!(try_redact_showplan(&redaction_failed(), grammar), Err(ShowplanRedactionError::NoMarkup));
        assert_eq!(redact_showplan(&redaction_failed(), grammar), redaction_failed());
        assert_eq!(try_redact_showplan("<!-- SECRET_ONLY_COMMENT -->", grammar), Err(ShowplanRedactionError::NoMarkup));
        assert_eq!(redact_showplan("<!-- SECRET_ONLY_COMMENT -->", grammar), redaction_failed());
        let mut many_attrs = String::from("<ShowPlanXML");
        for i in 0..=MAX_XML_ATTRS_PER_ELEMENT {
            many_attrs.push_str(&format!(" a{i}=\"1\""));
        }
        many_attrs.push_str("/>");
        assert_eq!(try_redact_showplan(&many_attrs, grammar), Err(ShowplanRedactionError::TooManyAttributes));
    }
}
