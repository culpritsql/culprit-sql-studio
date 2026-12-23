//! Discriminate native access volume from rows kept without treating operator output as parameter cardinality.
use super::*;
use culprit_model::i18n::recipe;
use culprit_model::plan::access::{AccessMeasurement, differs_materially, exact_observed_rows};
pub(super) use culprit_model::plan::access::{exact_count, serial_executions};
use culprit_model::{i18n::Message, message};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AccessDifference {
    Volume,
    Selectivity,
    Both,
    Undetermined,
}

pub(super) struct AccessComparison {
    measurement: AccessMeasurement,
    difference: Option<AccessDifference>,
}

impl AccessComparison {
    pub(super) fn from_node(cx: &Cx, node: &PlanNode) -> Option<Self> {
        let measurement = AccessMeasurement::from_node(cx.plan, cx.node_ids_unique, node, cx.ancestors(node))?;
        let estimated = measurement.estimated_accessed();
        let actual = measurement.actual_accessed();
        let difference = measurement.output_counts().map(|(expected, output)| {
            let volume = differs_materially(estimated, actual);
            let selectivity =
                estimated > 0.0 && actual > 0.0 && differs_materially(expected / estimated, output / actual);
            match (volume, selectivity) {
                (true, false) => AccessDifference::Volume,
                (false, true) => AccessDifference::Selectivity,
                (true, true) => AccessDifference::Both,
                (false, false) => AccessDifference::Undetermined,
            }
        });
        Some(Self { measurement, difference })
    }

    pub(super) fn output_counts(&self) -> Option<(f64, f64)> {
        self.measurement.output_counts()
    }

    pub(super) fn actual_accessed(&self) -> f64 {
        self.measurement.actual_accessed()
    }

    pub(super) fn detail(&self) -> Message {
        let counts = if self.measurement.completed_input() {
            message!(
                "insight.relational_input.completed_input_counts",
                estimated = format::plan_rows(self.measurement.estimated_accessed()),
                actual = format::plan_rows(self.measurement.actual_accessed())
            )
        } else {
            message!(
                "insight.relational_input.access_counts",
                estimated = format::plan_rows(self.measurement.estimated_accessed()),
                actual = format::plan_rows(self.measurement.actual_accessed())
            )
        };
        let distinction = match self.difference {
            Some(AccessDifference::Volume) if self.measurement.completed_input() => {
                message!("insight.relational_input.completed_input_volume")
            }
            Some(AccessDifference::Undetermined) if self.measurement.completed_input() => {
                message!("insight.relational_input.completed_input_undetermined")
            }
            Some(AccessDifference::Volume) => message!("insight.relational_input.access_volume"),
            Some(AccessDifference::Selectivity) => message!("insight.relational_input.selectivity"),
            Some(AccessDifference::Both) => message!("insight.relational_input.access_and_selectivity"),
            Some(AccessDifference::Undetermined) => message!("insight.relational_input.access_undetermined"),
            None => self.unavailable_output_detail(),
        };
        Message::paragraph(vec![counts, distinction])
    }

    pub(super) fn investigation_message(&self) -> culprit_model::i18n::Message {
        match self.difference {
            Some(AccessDifference::Volume) if self.measurement.completed_input() => {
                culprit_model::message!("insight.relational_input.investigate_completed_input")
            }
            Some(AccessDifference::Volume) => culprit_model::message!("insight.relational_input.investigate_volume"),
            Some(AccessDifference::Selectivity) => {
                culprit_model::message!("insight.relational_input.investigate_selectivity")
            }
            Some(AccessDifference::Both | AccessDifference::Undetermined) | None => {
                culprit_model::message!("insight.relational_input.investigate_both")
            }
        }
    }

    pub(super) fn underestimated(&self) -> bool {
        self.measurement.underestimated()
    }

    fn output_detail(&self) -> Option<Message> {
        let (estimated, actual) = self.measurement.output_counts()?;
        Some(message!(
            "insight.relational_input_access.output_counts",
            estimated = format::plan_rows(estimated),
            actual = format::plan_rows(actual)
        ))
    }

    pub(super) fn root_output_detail(&self, cx: &Cx, node: &PlanNode) -> Option<Message> {
        (self.measurement.completed_input() && cx.plan.root.id != node.id)
            .then_some(cx.plan.root.act_rows)
            .flatten()
            .filter(|value| exact_observed_rows(*value))
            .map(|rows| message!("insight.relational_input.root_output", actual = format::plan_rows(rows)))
    }

    fn unavailable_output_detail(&self) -> Message {
        match self.measurement.output() {
            (Some(estimated), None) => {
                message!(
                    "insight.relational_input_access.actual_output_unavailable",
                    estimated = format::plan_rows(estimated)
                )
            }
            (None, Some(actual)) => {
                message!(
                    "insight.relational_input_access.estimated_output_unavailable",
                    actual = format::plan_rows(actual)
                )
            }
            _ => message!("insight.relational_input_access.output_unavailable"),
        }
    }
}

const MAX_ACCESS_CONCERNS: usize = 2;

/// Output can match its estimate while unexpectedly high access is offset by a lower kept fraction. Only actual
/// underestimation is evidence here: fewer accessed rows can follow early termination of a correctly estimated run.
pub(super) fn access_misestimates(cx: &Cx, output_concerns: &[Draft]) -> Vec<Draft> {
    if cx.plan.kind != PlanKind::Actual {
        return Vec::new();
    }
    let mut candidates: Vec<_> = cx
        .nodes
        .iter()
        .copied()
        .filter(|node| !output_concerns.iter().any(|concern| concern.nodes.contains(&node.id)))
        .filter_map(|node| {
            let kind = relational_input_kind(node)?;
            let access = AccessComparison::from_node(cx, node)?;
            access.underestimated().then_some((node, kind, access))
        })
        .collect();
    candidates.sort_by(|left, right| right.2.actual_accessed().total_cmp(&left.2.actual_accessed()));
    candidates
        .into_iter()
        .take(MAX_ACCESS_CONCERNS)
        .map(|(node, kind, access)| access_concern(cx, node, kind, &access))
        .collect()
}

fn access_concern(
    cx: &Cx,
    node: &PlanNode,
    kind: culprit_model::plan::RelationalInputKind,
    access: &AccessComparison,
) -> Draft {
    let input = what_for_grammar(cx.input.policy(), node);
    let mut concern = Draft::new(
        PortablePlanRule::RelationalInputAccess.id(),
        InsightArea::Statistics,
        cx.share(node),
        vec![node.id],
    );
    concern.cap = Severity::Medium;
    concern.title = recipe(|| {
        t!(
            "insight.relational_input_access.title",
            input = &input,
            estimated = rows_text(access.measurement.estimated_accessed()),
            actual = rows_text(access.actual_accessed())
        )
    });
    let mut detail = vec![access.detail()];
    detail.extend(access.output_detail());
    detail.extend(access.root_output_detail(cx, node));
    concern.detail = Message::paragraph(detail);
    let leaf = node_table_label(cx.input.policy(), node).unwrap_or_else(|| table_leaf(&input));
    let advice = statistics::relational_input_advice_message(kind, &leaf);
    concern.fix = Message::paragraph(vec![access.investigation_message(), advice]);
    concern.verify = message!("insight.relational_input.verify");
    concern
}
