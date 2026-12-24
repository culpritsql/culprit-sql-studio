//! Project one Showplan operator from its own evidence. The tree walker owns child order and native ID binding.
use super::{
    Counters, EXCHANGE_SPILL, LocalName, attr_f64, child, children, column_name, copy_attrs, estimated_cpu_share,
    hash_join, is_true, names, native_boolean, node_kind, predicate_of, relational_inputs, runtime_counters,
    scan_completion, seek_predicate_of, truncate, unbracket, warnings_of,
};
use crate::plan::page_server_io::PlanPageServerIo;
use culprit_model::plan::{NodeRuntime, PlanNode, PlanNodeFacts};
use culprit_model::{PlanJoinKind, PlanNodeNames, PlanRelationKind, Properties};
use roxmltree::Node;

/// RelOp attributes worth showing in the node detail panel.
const RELOP_PROPS: &[&str] = &[
    "PhysicalOp",
    "LogicalOp",
    "EstimateRows",
    "EstimateRowsWithoutRowGoal",
    "EstimatedRowsRead",
    "TableCardinality",
    "EstimateIO",
    "EstimateCPU",
    "AvgRowSize",
    "EstimatedTotalSubtreeCost",
    "EstimateRebinds",
    "EstimateRewinds",
    "EstimatedExecutionMode",
    "Parallel",
    "Partitioned",
];

const OPERATOR_PROPS: &[&str] =
    &["Ordered", "ScanDirection", "ForcedIndex", "ForceSeek", "ForceScan", "NoExpandHint", "Storage", "ManyToMany"];

pub(super) struct Projection {
    pub node: PlanNode,
    /// The display fallback for an absent ID cannot own native I/O or lookup evidence.
    pub id: Option<u32>,
    pub remote_io: Option<PlanPageServerIo>,
    pub rows_read: Option<f64>,
    pub estimated_read: Option<f64>,
}

pub(super) fn project(relop: Node, operator: Option<Node>) -> Projection {
    let physical = relop.attribute("PhysicalOp").unwrap_or("Unknown");
    let logical = relop.attribute("LogicalOp").unwrap_or_default();
    let is_lookup = operator.and_then(|o| o.attribute("Lookup")).is_some_and(is_true);
    let op = if is_lookup && physical.contains("Clustered Index") { "Key Lookup" } else { physical }.to_owned();
    let (object, index) = operator.and_then(object_of).unwrap_or((None, None));
    let native_object = operator.and_then(|operator| {
        let mut objects = children(operator, "Object");
        let object = objects.next()?;
        objects.next().is_none().then_some(object)
    });
    let names = native_object.map(names::operator).unwrap_or_default();
    let relation_kind = native_object.and_then(|object| original_index_parent_kind(object, &names));
    let seek_predicate = operator.and_then(seek_predicate_of);
    let predicate = operator.and_then(predicate_of);

    let est_executions = 1.0 + attr_f64(relop, "EstimateRebinds") + attr_f64(relop, "EstimateRewinds");
    let table_rows = relop.attribute("TableCardinality").and_then(|v| v.parse().ok());

    let warnings = child(relop, "Warnings");
    let mut facts = operator_facts(relop, operator, warnings, physical, logical, relation_kind);
    let mut props = display_properties(relop, operator, warnings, &facts);
    let Counters {
        rows: act_rows,
        executions: act_executions,
        elapsed_ms: act_time_ms,
        rows_read,
        actual_rows_read,
        mut runtime,
        page_server_io: remote_io,
    } = child(relop, "RunTimeInformation").map(|rt| runtime_counters(rt, &mut props, &mut facts)).unwrap_or_default();
    // Runtime includes writes from every nested detail. The panel lists the direct spill records.
    let spilled: f64 = warnings
        .map(|w| {
            w.descendants().filter_map(|d| d.attribute("WritesToTempDb")).filter_map(|v| v.parse::<f64>().ok()).sum()
        })
        .unwrap_or(0.0);
    if spilled > 0.0 {
        runtime.get_or_insert_with(NodeRuntime::default).spill_pages = Some(spilled);
    }

    let warnings = warnings.map(warnings_of).unwrap_or_default();
    let estimated_read = relop.attribute("EstimatedRowsRead").and_then(|v| v.parse::<f64>().ok());
    facts.access_rows = culprit_model::plan_facts::PlanAccessRows::new(estimated_read, actual_rows_read);
    let id = relop.attribute("NodeId").and_then(|v| v.parse().ok());
    let mut node = PlanNode {
        facts,
        id: id.unwrap_or(0),
        names,
        kind: node_kind(&op, logical),
        detail: (!logical.is_empty() && logical != physical && logical != op).then(|| logical.to_owned()),
        op,
        object,
        index,
        seek_predicate,
        predicate,
        est_rows: 0.0,
        est_executions,
        act_rows,
        act_executions,
        rows_read: None,
        table_rows,
        subtree_cost: attr_f64(relop, "EstimatedTotalSubtreeCost"),
        self_cost: 0.0,
        act_time_ms,
        runtime,
        warnings,
        props,
        children: Vec::new(),
    };
    node.set_stated_rows(relop.attribute("EstimateRows").and_then(|v| v.parse().ok()));
    Projection { node, id, remote_io, rows_read, estimated_read }
}

fn operator_facts(
    relop: Node,
    operator: Option<Node>,
    warnings: Option<Node>,
    physical: &str,
    logical: &str,
    relation_kind: Option<PlanRelationKind>,
) -> PlanNodeFacts {
    let execution_population = scan_completion::read(relop);
    let (user_functions, functions_in_seek_only) = scalar_calls(relop);
    let join_kind = match logical {
        "Inner Join" => Some(PlanJoinKind::Inner),
        "Left Outer Join" => Some(PlanJoinKind::Left),
        "Right Outer Join" => Some(PlanJoinKind::Right),
        "Full Outer Join" => Some(PlanJoinKind::Full),
        "Left Semi Join" | "Right Semi Join" => Some(PlanJoinKind::Semi),
        "Left Anti Semi Join" | "Right Anti Semi Join" => Some(PlanJoinKind::Anti),
        _ => None,
    };
    // A cross join is explicitly non-inner even though it has no portable join kind.
    let inner_join = match logical {
        "Cross Join" => Some(false),
        _ => join_kind.map(|kind| kind == PlanJoinKind::Inner),
    };
    PlanNodeFacts {
        index_spool: (physical == "Index Spool" && logical == "Eager Spool")
            .then_some(culprit_model::plan_facts::PlanIndexSpool::Eager),
        parallel_operator: relop.attribute("Parallel").and_then(native_boolean),
        estimated_cpu_share: estimated_cpu_share(relop),
        relational_input: operator.and_then(relational_inputs::from_operator),
        hash_build_input: hash_join::build_input(relop),
        serial_execution_count: execution_population
            .as_ref()
            .and_then(|population| scan_completion::serial_execution_count(relop, population)),
        inner_join,
        join_kind,
        scan_completion: operator.filter(|operator| operator.has_tag_name_local("TableScan")).and(execution_population),
        estimated_row_bytes: relop
            .attribute("AvgRowSize")
            .and_then(|v| v.parse::<f64>().ok())
            .and_then(culprit_model::plan_facts::nonnegative),
        output_columns: child(relop, "OutputList").map(|o| {
            children(o, "ColumnReference").filter_map(|c| c.attribute("Column")).map(str::to_string).collect()
        }),
        storage: operator.and_then(|o| o.attribute("Storage")).map(str::to_string),
        relation_kind,
        conversions: warnings
            .map(|w| {
                children(w, "PlanAffectingConvert")
                    .map(|w| culprit_model::plan::PlanConversion {
                        issue: culprit_model::plan::PlanConversionIssue::from_source(
                            w.attribute("ConvertIssue").unwrap_or("Convert"),
                        ),
                        expression: w.attribute("Expression").unwrap_or("").into(),
                    })
                    .collect()
            })
            .unwrap_or_default(),
        many_to_many: operator.and_then(|o| o.attribute("ManyToMany")).map(is_true),
        table_alias: operator.and_then(|o| child(o, "Object")).and_then(|o| o.attribute("Alias")).map(unbracket),
        user_functions,
        functions_in_seek_only,
        columns_without_statistics: warnings
            .and_then(|w| child(w, "ColumnsWithNoStatistics"))
            .map(|cols| children(cols, "ColumnReference").map(column_name).map(|c| unbracket(&c)).collect())
            .unwrap_or_default(),
        estimated_execution_mode: relop
            .attribute("EstimatedExecutionMode")
            .map(culprit_model::plan::PlanExecutionMode::from_source),
        estimated_rows_without_goal: relop
            .attribute("EstimateRowsWithoutRowGoal")
            .and_then(|v| v.parse::<f64>().ok())
            .and_then(culprit_model::plan_facts::nonnegative),
        exchange_spill: warnings.and_then(|w| child(w, "ExchangeSpillDetails")).map(|_| true),
        ..Default::default()
    }
}

/// Render the same admitted output columns, function calls and missing statistics as the typed facts.
fn display_properties(
    relop: Node,
    operator: Option<Node>,
    warnings: Option<Node>,
    facts: &PlanNodeFacts,
) -> Properties {
    let mut props = Properties::new();
    copy_attrs(relop, RELOP_PROPS, &mut props);
    if let Some(operator) = operator {
        copy_attrs(operator, OPERATOR_PROPS, &mut props);
    }
    if let Some(columns) = facts.output_columns.as_ref().filter(|columns| !columns.is_empty()) {
        props.insert("OutputList".into(), columns.join(", "));
    }
    if !facts.user_functions.is_empty() {
        props.insert("UserDefinedFunctions".into(), truncate(facts.user_functions.join(", ")));
    }
    if facts.functions_in_seek_only == Some(true) {
        props.insert(culprit_model::plan::UDF_IN_SEEK_ONLY.into(), "true".into());
    }
    if let Some(w) = warnings {
        // Pages a spill wrote to tempdb (8 KB each), summed over sort, hash and exchange spills.
        let pages: f64 = w
            .children()
            .filter(|d| matches!(d.tag_name().name(), "SortSpillDetails" | "HashSpillDetails" | "ExchangeSpillDetails"))
            .map(|d| attr_f64(d, "WritesToTempDb"))
            .sum();
        if pages > 0.0 {
            props.insert("TempdbWritesPages".into(), pages.to_string());
        }
    }
    if facts.exchange_spill == Some(true) {
        props.insert(EXCHANGE_SPILL.into(), "true".into());
    }
    if !facts.columns_without_statistics.is_empty() {
        props.insert("ColumnsWithNoStatistics".into(), facts.columns_without_statistics.join(", "));
    }
    props
}

/// Only calls whose nearest operator is this one count. Seek keys are evaluated once per seek.
fn scalar_calls(relop: Node) -> (Vec<String>, Option<bool>) {
    let calls: Vec<(String, bool)> = relop
        .descendants()
        .filter(|n| n.has_tag_name_local("UserDefinedFunction"))
        .filter(|n| n.ancestors().skip(1).find(|a| a.has_tag_name_local("RelOp")) == Some(relop))
        .filter_map(|n| {
            let in_seek = n
                .ancestors()
                .skip(1)
                .take_while(|a| *a != relop)
                .any(|a| a.has_tag_name_local("SeekPredicates") || a.has_tag_name_local("SeekPredicateNew"));
            Some((n.attribute("FunctionName")?, in_seek))
        })
        .map(|(name, in_seek)| {
            // [db].[schema].[function] → schema.function
            let mut parts: Vec<String> = name.rsplit("].[").take(2).map(unbracket).collect();
            parts.reverse();
            (parts.join("."), in_seek)
        })
        .collect();
    let seek_only = (!calls.is_empty()).then(|| calls.iter().all(|(_, in_seek)| *in_seek));
    (calls.into_iter().map(|(name, _)| name).collect(), seek_only)
}

/// Direct native ownership only. Missing/general/unknown kinds do not establish an ordinary table.
fn original_index_parent_kind(object: Node, names: &PlanNodeNames) -> Option<PlanRelationKind> {
    names.relation.as_ref()?;
    names.index.as_ref()?;
    match object.attribute("IndexKind")? {
        "ViewClustered" | "ViewNonClustered" => Some(PlanRelationKind::IndexedView),
        _ => None,
    }
}

fn object_of(operator: Node) -> Option<(Option<String>, Option<String>)> {
    let object = child(operator, "Object")?;
    let schema = object.attribute("Schema").map(unbracket);
    let table = object.attribute("Table").map(unbracket);
    let qualified = match (schema, table) {
        (Some(s), Some(t)) => Some(format!("{s}.{t}")),
        (None, Some(t)) => Some(t),
        _ => None,
    };
    Some((qualified, object.attribute("Index").map(unbracket)))
}
