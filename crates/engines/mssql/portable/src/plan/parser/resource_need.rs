//! Which steps of a plan keep rows until they have all of them, in query memory or in tempdb. SQL Server gives a share of
//! the memory only to some steps, and writes that share down.
use super::names::relation;
use super::{LocalName, children, query_plan_of, select_native_statement};
use roxmltree::Node;

/// What the server computed for one run when it made the plan. Nothing here was measured.
#[derive(Debug, Clone, PartialEq)]
pub struct ResourceNeed {
    /// For a run without parallel workers. A parallel run asks for its own amount.
    pub desired_kibibytes: Option<u64>,
    /// The steps with a share of the memory. If it isn't enough for their rows, they go on in tempdb. Those with the most
    /// bytes to keep come first.
    pub in_memory: Vec<KeepingStep>,
    /// The spools. They keep their rows in tempdb in any case.
    pub in_tempdb: Vec<KeepingStep>,
    /// The temporary tables and table variables that the statement inserts into.
    pub fills: Vec<String>,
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
        Some(ResourceNeed {
            desired_kibibytes: desired.and_then(|value| value.parse().ok()),
            in_memory: largest_first(plan.descendants().filter_map(with_memory)),
            in_tempdb: largest_first(plan.descendants().filter_map(spool)),
            fills: filled(plan),
            compresses_into: compresses_into(plan),
        })
    })
}

fn largest_first(steps: impl Iterator<Item = KeepingStep>) -> Vec<KeepingStep> {
    let mut steps = steps.collect::<Vec<_>>();
    steps.sort_by(|one, other| other.bytes().total_cmp(&one.bytes()).then(one.node.cmp(&other.node)));
    steps
}

fn with_memory(node: Node<'_, '_>) -> Option<KeepingStep> {
    if !node.has_tag_name_local("RelOp") || children(node, "MemoryFractions").next().is_none() {
        return None;
    }
    let operator = node.attribute("PhysicalOp")?;
    let logical = node.attribute("LogicalOp").unwrap_or(operator);
    let is_a_sort = logical.contains(operator);
    // A sort keeps what it reads, and a hash join its first input. A hash match that groups keeps one row for each group.
    let groups = !is_a_sort && ["Aggregate", "Distinct"].iter().any(|word| logical.contains(word));
    let kept = if groups { node } else { first_input(node)? };
    let name = if is_a_sort { logical.to_owned() } else { format!("{operator} ({logical})") };
    keeping(node, kept, name)
}

/// A spool that reads what another one keeps has no input of its own.
fn spool(node: Node<'_, '_>) -> Option<KeepingStep> {
    let operator = node.attribute("PhysicalOp").filter(|_| node.has_tag_name_local("RelOp"))?;
    let keeps_rows = ["Table Spool", "Index Spool"].contains(&operator);
    keeping(node, first_input(node).filter(|_| keeps_rows)?, operator.to_owned())
}

/// The step at `node` keeps the rows that come out of `kept`.
fn keeping(node: Node<'_, '_>, kept: Node<'_, '_>, name: String) -> Option<KeepingStep> {
    let number = |name| kept.attribute(name)?.parse::<f64>().ok().filter(|value| value.is_finite() && *value >= 0.0);
    Some(KeepingStep {
        node: node.attribute("NodeId")?.parse().ok()?,
        name,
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

/// What an insert writes into. An update, a delete and a merge are none.
fn inserted<'a, 'i>(node: Node<'a, 'i>) -> impl Iterator<Item = Node<'a, 'i>> {
    let is_insert = node.has_tag_name_local("RelOp") && node.attribute("LogicalOp") == Some("Insert");
    node.children().filter(move |_| is_insert).flat_map(|write| children(write, "Object"))
}

/// The other changes of such a table count their memory in the plan like every other statement.
fn compressed(node: Node<'_, '_>) -> Option<String> {
    inserted(node).filter(|object| object.attribute("Storage") == Some("ColumnStore")).find_map(table)
}

fn filled(plan: Node<'_, '_>) -> Vec<String> {
    let mut names = Vec::new();
    for object in plan.descendants().flat_map(inserted) {
        let Some(name) = relation(object).map(|table| table.relation.as_str().to_owned()) else { continue };
        if name.starts_with(['#', '@']) && !names.contains(&name) {
            names.push(name);
        }
    }
    names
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
