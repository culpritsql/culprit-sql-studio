//! Which steps of a plan asked for query memory. SQL Server gives a share of it only to these, and writes the share down.
use super::names::relation;
use super::{children, query_plan_of, select_native_statement};
use roxmltree::Node;

/// What the server computed for one run when it made the plan. Nothing here was measured.
#[derive(Debug, Clone, PartialEq)]
pub struct MemoryNeed {
    /// For a run without parallel workers. A parallel run asks for its own amount.
    pub desired_kibibytes: Option<u64>,
    /// Those with the most bytes to keep come first.
    pub steps: Vec<MemoryStep>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct MemoryStep {
    pub node: u32,
    /// In the words of the plan, such as `TopN Sort` or `Hash Match (Inner Join)`.
    pub name: String,
    /// The rows that it was expected to keep in one run.
    pub rows: f64,
    pub row_bytes: u64,
    /// The tables below it, if there are only a few.
    pub tables: Vec<String>,
}

impl MemoryStep {
    fn bytes(&self) -> f64 {
        self.rows * self.row_bytes as f64
    }
}

const MOST_TABLES: usize = 3;

/// `None` if this isn't one statement with one plan. A plan without such a step has none in its list.
pub fn memory_need(xml: &str) -> Option<MemoryNeed> {
    crate::plan::xml::read(xml, |document| {
        let document = document.ok()?;
        let plan = query_plan_of(select_native_statement(&document, None).ok()?)?;
        let desired = children(plan, "MemoryGrantInfo").next().and_then(|grant| grant.attribute("SerialDesiredMemory"));
        let mut steps = plan.descendants().filter_map(step).collect::<Vec<_>>();
        steps.sort_by(|one, other| other.bytes().total_cmp(&one.bytes()).then(one.node.cmp(&other.node)));
        Some(MemoryNeed { desired_kibibytes: desired.and_then(|value| value.parse().ok()), steps })
    })
}

fn step(node: Node<'_, '_>) -> Option<MemoryStep> {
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
    Some(MemoryStep {
        node: node.attribute("NodeId")?.parse().ok()?,
        name: if is_a_sort { logical.to_owned() } else { format!("{operator} ({logical})") },
        rows: number("EstimateRows")?,
        row_bytes: number("AvgRowSize")? as u64,
        tables: tables(node),
    })
}

/// The first operator below this one. The elements in between belong to the operator itself.
fn first_input<'a, 'i>(node: Node<'a, 'i>) -> Option<Node<'a, 'i>> {
    node.descendants().find(|below| *below != node && below.has_tag_name_local("RelOp"))
}

fn tables(node: Node<'_, '_>) -> Vec<String> {
    let mut tables = Vec::new();
    for object in node.descendants().filter(|below| below.has_tag_name_local("Object")) {
        let Some(table) = relation(object) else { continue };
        let name = match &table.schema {
            Some(schema) => format!("{}.{}", schema.as_str(), table.relation.as_str()),
            None => table.relation.as_str().to_owned(),
        };
        if !tables.contains(&name) {
            tables.push(name);
        }
    }
    if tables.len() > MOST_TABLES { Vec::new() } else { tables }
}

#[cfg(test)]
mod tests;
