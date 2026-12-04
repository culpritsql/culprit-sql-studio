//! Choose the same statement and operator tree as the decoder, without a native XML DOM.
use culprit_model::{
    Result,
    plan::{MAX_PLAN_DEPTH, too_deep},
};

use super::{
    showplan::{Element, walk_document},
    xml::document_text,
};

pub(super) const RELOP_METADATA: &[&str] =
    &["OutputList", "Warnings", "MemoryFractions", "RunTimeInformation", "RunTimePartitionSummary", "InternalInfo"];

#[derive(Default)]
struct Frame<'a> {
    tag: &'a str,
    position: usize,
    cost: f64,
    first_relop: Option<usize>,
    query: Option<usize>,
    condition: Option<Option<usize>>,
    nearest_relop_depth: usize,
    last_operator_depth: usize,
}

impl Frame<'_> {
    fn absorb(&mut self, child: &Self) {
        let operator_depth = child.last_operator_depth + 1;
        let nearest = if child.tag == "RelOp" {
            self.first_relop.get_or_insert(operator_depth);
            operator_depth
        } else {
            child.nearest_relop_depth
        };
        self.nearest_relop_depth = self.nearest_relop_depth.max(nearest);
        if !RELOP_METADATA.contains(&child.tag) {
            self.last_operator_depth = child.nearest_relop_depth;
        }
        match child.tag {
            "QueryPlan" => {
                self.query.get_or_insert(child.first_relop.unwrap_or_default());
            }
            "Condition" => {
                self.condition.get_or_insert(child.query);
            }
            _ => {}
        }
    }

    fn candidate(&self) -> Option<(f64, usize, usize)> {
        let depth = match self.tag {
            "StmtSimple" => self.query?,
            "StmtCond" => self.condition.flatten()?,
            _ => return None,
        };
        Some((self.cost, self.position, depth))
    }
}

pub(super) fn require_operator_depth(xml: &str) -> Result<()> {
    let (xml, _) = document_text(xml);
    let mut stack: Vec<Frame<'_>> = Vec::new();
    let mut selected: Option<(f64, usize, usize)> = None;
    let well_formed = walk_document(xml, |element| match element {
        Element::Start { tag, position, statement_cost } => {
            stack.push(Frame { tag, position, cost: statement_cost, ..Frame::default() });
        }
        Element::End => {
            let frame = stack.pop().expect("a validated XML end follows an open");
            if let Some(candidate) = frame.candidate()
                && selected.is_none_or(|(cost, position, _)| {
                    candidate.0.total_cmp(&cost).then(candidate.1.cmp(&position)).is_gt()
                })
            {
                selected = Some(candidate);
            }
            if let Some(parent) = stack.last_mut() {
                parent.absorb(&frame);
            }
        }
    });
    // The enabled decoder supplies the existing classified error for malformed XML.
    if well_formed.is_some() && selected.is_some_and(|(_, _, depth)| depth > MAX_PLAN_DEPTH) {
        return Err(too_deep());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn statement(depth: usize, cost: usize) -> String {
        format!(
            "<StmtSimple StatementSubTreeCost=\"{cost}\"><QueryPlan>{}{}{}</QueryPlan></StmtSimple>",
            "<RelOp><Sequence>".repeat(depth - 1),
            "<RelOp><TableScan/></RelOp>",
            "</Sequence></RelOp>".repeat(depth - 1)
        )
    }

    #[test]
    fn lexical_preflight_checks_the_selected_statement_with_or_without_the_decoder() {
        let valid = statement(MAX_PLAN_DEPTH, 1);
        let deep = statement(MAX_PLAN_DEPTH + 1, 1);
        let xml = |first: &str, second: &str| format!("<ShowPlanXML>{first}{second}</ShowPlanXML>");
        assert!(require_operator_depth(&xml(&deep, &valid)).is_ok());
        assert!(require_operator_depth(&xml(&valid, &deep)).is_err());
        assert!(require_operator_depth(&xml(&statement(1, 2), &deep)).is_ok());
    }
}
