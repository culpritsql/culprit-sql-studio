//! Which steps of a plan asked for query memory. SQL Server gives a share of it only to these, and writes the share down.
use super::names::relation;
use super::{LocalName, children, query_plan_of, select_native_statement};
use roxmltree::Node;

/// What the server computed for one run when it made the plan. Nothing here was measured.
#[derive(Debug, Clone, PartialEq)]
pub struct ResourceNeed {
    /// For a run without parallel workers. A parallel run asks for its own amount.
    pub desired_kibibytes: Option<u64>,
    /// Those with the most bytes to keep come first.
    pub steps: Vec<KeepingStep>,
    /// A table stored by columns that the statement inserts into. The server reserves memory to compress the new rows, but
    /// writes neither an amount nor a share of it into the plan.
    pub compresses_into: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct KeepingStep {
    pub node: u32,
    /// In the words of the plan, such as `TopN Sort` or `Hash Match (Inner Join)`.
    pub name: String,
    /// The rows that it was expected to keep in one run.
    pub rows: f64,
    pub row_bytes: u64,
    /// The tables below it, if there are only a few.
    pub tables: Vec<String>,
}

impl KeepingStep {
    fn bytes(&self) -> f64 {
        self.rows * self.row_bytes as f64
    }
}

const MOST_TABLES: usize = 3;

/// `None` if this isn't one statement with one plan. A plan without such a step has none in its list.
pub fn resource_need(xml: &str) -> Option<ResourceNeed> {
    crate::plan::xml::read(xml, |document| {
        let document = document.ok()?;
        let plan = query_plan_of(select_native_statement(&document, None).ok()?)?;
        let desired = children(plan, "MemoryGrantInfo").next().and_then(|grant| grant.attribute("SerialDesiredMemory"));
        let mut steps = plan.descendants().filter_map(step).collect::<Vec<_>>();
        steps.sort_by(|one, other| other.bytes().total_cmp(&one.bytes()).then(one.node.cmp(&other.node)));
        Some(ResourceNeed {
            desired_kibibytes: desired.and_then(|value| value.parse().ok()),
            steps,
            compresses_into: compresses_into(plan),
        })
    })
}

fn step(node: Node<'_, '_>) -> Option<KeepingStep> {
    if !node.has_tag_name_local("RelOp") || children(node, "MemoryFractions").next().is_none() {
        return None;
    }
    let operator = node.attribute("PhysicalOp")?;
    let logical = node.attribute("LogicalOp").unwrap_or(operator);
    let is_a_sort = logical.contains(operator);
    // A sort keeps what it reads, and a hash join its first input. A hash match that groups keeps one row for each group.
    let groups = !is_a_sort && ["Aggregate", "Distinct"].iter().any(|word| logical.contains(word));
    let kept = if groups { node } else { first_input(node)? };
    let number = |name| kept.attribute(name)?.parse::<f64>().ok().filter(|value| value.is_finite() && *value >= 0.0);
    Some(KeepingStep {
        node: node.attribute("NodeId")?.parse().ok()?,
        name: if is_a_sort { logical.to_owned() } else { format!("{operator} ({logical})") },
        rows: number("EstimateRows")?,
        row_bytes: number("AvgRowSize")? as u64,
        tables: tables(node),
    })
}

/// The table stored by columns that this plan inserts into. On SQL Server 2022, the plan of such an insert said 0 KB and the
/// server reserved 114,504. Behind a sort it said 87,496, and the server reserved 288,976.
pub(super) fn compresses_into(plan: Node<'_, '_>) -> Option<String> {
    plan.descendants().find_map(compressed)
}

/// An update, a delete and a merge count their memory in the plan like every other statement.
fn compressed(node: Node<'_, '_>) -> Option<String> {
    let is_insert = node.has_tag_name_local("RelOp") && node.attribute("LogicalOp") == Some("Insert");
    let written = node.children().filter(|_| is_insert).flat_map(|write| children(write, "Object"));
    written.filter(|object| object.attribute("Storage") == Some("ColumnStore")).find_map(table)
}

/// The first operator below this one. The elements in between belong to the operator itself.
fn first_input<'a, 'i>(node: Node<'a, 'i>) -> Option<Node<'a, 'i>> {
    node.descendants().find(|below| *below != node && below.has_tag_name_local("RelOp"))
}

fn table(object: Node<'_, '_>) -> Option<String> {
    let table = relation(object)?;
    Some(match &table.schema {
        Some(schema) => format!("{}.{}", schema.as_str(), table.relation.as_str()),
        None => table.relation.as_str().to_owned(),
    })
}

fn tables(node: Node<'_, '_>) -> Vec<String> {
    let mut tables = Vec::new();
    for name in node.descendants().filter(|below| below.has_tag_name_local("Object")).filter_map(table) {
        if !tables.contains(&name) {
            tables.push(name);
        }
    }
    if tables.len() > MOST_TABLES { Vec::new() } else { tables }
}

#[cfg(test)]
mod tests;
