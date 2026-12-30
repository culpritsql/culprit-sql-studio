//! Inspect one original statement before privacy removes its database namespace. Return only
//! typed node identities and operations. No object names, statement text or XML leave the parser.
use super::names::{identifier, optional_identifier};
use super::{LocalName, Node, operator_element, query_plan_of, select_native_statement};
use crate::plan::{MssqlPageWriteAccess, PageWriteOperation};
use std::collections::BTreeSet;

pub struct WriteTarget<'a> {
    pub database: &'a str,
    /// Missing if the login can't see its name.
    pub object: Option<WrittenObject<'a>>,
}

pub struct WrittenObject<'a> {
    pub schema: &'a str,
    pub table: &'a str,
    pub index: Option<&'a str>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PlannedWrites {
    ReadOnly,
    OtherTarget,
    /// It writes to the database of a target without a name, so nobody can tell whether it writes to that one.
    Unnamed,
    Target(Vec<MssqlPageWriteAccess>),
}

/// What one operator writes to, compared with the target.
enum Written {
    Target,
    Other,
    Unnamed,
}

/// A missing or ambiguous identity, unsupported operator or exceeded bound prevents classification.
pub fn planned_writes(xml: &str, statement: &str, target: WriteTarget<'_>, maximum: usize) -> Option<PlannedWrites> {
    crate::plan::xml::read(xml, |document| {
        let document = document.ok()?;
        let selected = select_native_statement(&document, None).ok()?;
        if !selected.has_tag_name_local("StmtSimple")
            || selected.attribute("StatementText").map(str::trim) != Some(statement.trim())
            || !top_level(selected)
        {
            return None;
        }
        let query = query_plan_of(selected)?;
        if nested_or_ambiguous(query) {
            return None;
        }
        classify(query, selected.attribute("StatementType"), &target, maximum)
    })
}

fn nested_or_ambiguous(query: Node<'_, '_>) -> bool {
    query.descendants().filter(Node::is_element).any(|node| {
        node != query && node.has_tag_name_local("QueryPlan")
            || matches!(
                node.tag_name().name(),
                "UDF" | "StoredProc" | "UserDefinedFunction" | "UserDefinedAggregate" | "TableValuedFunction"
            )
            || node.has_tag_name_local("InternalInfo")
                && node.descendants().any(|child| child.has_tag_name_local("RelOp"))
            || node.attribute("ContainsInlineScalarTsqlUdfs").is_some_and(|value| !matches!(value, "0" | "false"))
    })
}

fn classify(
    query: Node<'_, '_>,
    statement_type: Option<&str>,
    target: &WriteTarget<'_>,
    maximum: usize,
) -> Option<PlannedWrites> {
    let mut ids = BTreeSet::new();
    let mut writes = Vec::new();
    let (mut other, mut unnamed) = (false, false);
    for relop in query.descendants().filter(|node| node.has_tag_name_local("RelOp")) {
        let id = relop.attribute("NodeId")?.parse::<u32>().ok()?;
        if !ids.insert(id) {
            return None;
        }
        let physical = relop.attribute("PhysicalOp")?;
        let logical = relop.attribute("LogicalOp").unwrap_or_default();
        let Some(operation) = operation(physical) else {
            if modifying(physical) || modifying(logical) {
                return None;
            }
            continue;
        };
        let expected = match operation {
            PageWriteOperation::Insert => "Insert",
            PageWriteOperation::Update => "Update",
            PageWriteOperation::Delete => "Delete",
        };
        if logical != expected {
            return None;
        }
        match written(relop, target)? {
            Written::Target if writes.len() >= maximum => return None,
            Written::Target => writes.push(MssqlPageWriteAccess { node_id: id, operation }),
            Written::Other => other = true,
            Written::Unnamed => unnamed = true,
        }
    }
    if ids.is_empty() {
        return None;
    }
    if !writes.is_empty() {
        writes.sort_by_key(|access| access.node_id);
        return Some(PlannedWrites::Target(writes));
    }
    if unnamed {
        return Some(PlannedWrites::Unnamed);
    }
    if other {
        return Some(PlannedWrites::OtherTarget);
    }
    (statement_type == Some("SELECT")).then_some(PlannedWrites::ReadOnly)
}

fn operation(physical: &str) -> Option<PageWriteOperation> {
    match physical {
        "Table Insert" | "Index Insert" | "Clustered Index Insert" => Some(PageWriteOperation::Insert),
        "Table Update" | "Index Update" | "Clustered Index Update" => Some(PageWriteOperation::Update),
        "Table Delete" | "Index Delete" | "Clustered Index Delete" => Some(PageWriteOperation::Delete),
        _ => None,
    }
}

fn modifying(value: &str) -> bool {
    value.split_ascii_whitespace().any(|word| matches!(word, "Insert" | "Update" | "Delete" | "Merge"))
}

fn written(relop: Node<'_, '_>, target: &WriteTarget<'_>) -> Option<Written> {
    let operator = operator_element(relop)?;
    let mut objects = operator.children().filter(|node| node.has_tag_name_local("Object"));
    let object = objects.next()?;
    if objects.next().is_some() || object.attribute("Server").is_some() {
        return None;
    }
    let database = identifier(object.attribute("Database")?)?;
    let schema = identifier(object.attribute("Schema")?)?;
    let table = identifier(object.attribute("Table")?)?;
    let index = optional_identifier(object, "Index")?;
    if database != target.database {
        return Some(Written::Other);
    }
    let Some(target) = &target.object else { return Some(Written::Unnamed) };
    let is_target = schema == target.schema
        && table == target.table
        && match (target.index, index) {
            (Some(expected), Some(actual)) => expected == actual,
            (Some(_), None) => return None,
            (None, actual) => actual.is_none(),
        };
    Some(if is_target { Written::Target } else { Written::Other })
}

fn top_level(statement: Node<'_, '_>) -> bool {
    let mut parent = statement.parent();
    for name in ["Statements", "Batch", "BatchSequence", "ShowPlanXML"] {
        let Some(node) = parent else { return false };
        if !node.has_tag_name_local(name) {
            return false;
        }
        parent = node.parent();
    }
    parent.is_some_and(|node| node.is_root())
}

#[cfg(test)]
mod tests;
