//! The plans that a server keeps beside its counters. Each has a lifetime of its own, so what a plan counted is never part
//! of a statement's work. It only shows how the server ran the statement.
use culprit_model::{NativeQueryIdentity, i18n::Message, parse_utc_instant};
use culprit_protocol::{NativeReadContext, query_definitions::NativeRetainedPlan};
use std::{cmp::Reverse, collections::HashMap};

/// What only the engine knows about these plans.
#[derive(Clone, Copy)]
pub struct KeptPlans {
    /// Where a read says that it has them from.
    pub source: &'static str,
    /// What the reader calls that.
    pub label: fn(&NativeReadContext) -> Message,
    /// What their numbers mean, and whether the read has all of them.
    pub note: fn(is_complete: bool) -> Message,
}

/// The plans of one read by the ID of their query.
pub struct LastPlans<'a>(HashMap<&'a str, Vec<(usize, &'a NativeRetainedPlan)>>);

impl<'a> LastPlans<'a> {
    pub fn of(plans: impl IntoIterator<Item = &'a NativeRetainedPlan>) -> Self {
        let mut by_query: HashMap<_, Vec<_>> = HashMap::new();
        for (position, plan) in plans.into_iter().enumerate() {
            by_query.entry(plan.definition.identity.query.query_id.as_str()).or_default().push((position, plan));
        }
        Self(by_query)
    }

    /// The plan that this statement used last, with its position. Another user or another node can have the same query ID,
    /// so whatever else names the query of the plan has to name the statement too. `None` if nobody can say which of two
    /// plans was the last one.
    pub fn used_by(&self, statement: &NativeQueryIdentity) -> Option<(usize, &'a NativeRetainedPlan)> {
        let is_its_own = |plan: &NativeRetainedPlan| {
            let mut names = plan.definition.identity.query.qualifiers.iter();
            names.all(|(name, value)| statement.qualifiers.get(name) == Some(value))
        };
        let last_used = |plan: &NativeRetainedPlan| parse_utc_instant(plan.last_used.as_deref()?).ok();
        let mut own: Vec<_> =
            self.0.get(statement.query_id.as_str())?.iter().filter(|(_, plan)| is_its_own(plan)).collect();
        own.sort_by_key(|(_, plan)| Reverse(last_used(plan)));
        match own.as_slice() {
            [(_, last), (_, other), ..] if last_used(last) == last_used(other) => None,
            [last, ..] => Some(**last),
            [] => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{
        MeasurementScope, NativeIdentity, NativePlanIdentity,
        native_counters::NativeCounterSet,
        plan::{DefinitionPayload, PayloadUnavailable},
    };
    use culprit_protocol::query_definitions::PlanDefinition;
    use std::collections::BTreeMap;

    fn query(id: &str, names: &[(&str, &str)]) -> NativeQueryIdentity {
        let qualifiers = names.iter().map(|&(name, value)| (name.to_owned(), value.to_owned())).collect();
        NativeQueryIdentity { query_id: id.into(), qualifiers }
    }

    fn plan(of: NativeQueryIdentity, last_used: Option<&str>) -> NativeRetainedPlan {
        let identity = NativePlanIdentity { plan_id: "1".into(), qualifiers: BTreeMap::new(), query: of };
        NativeRetainedPlan {
            definition: PlanDefinition {
                id: "plan".into(),
                identity,
                query_definition_id: None,
                engine_version: None,
                native_properties: BTreeMap::new(),
                source_text_bytes: None,
                plan: DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing },
            },
            counters: NativeCounterSet {
                identity: NativeIdentity::new("plan"),
                scope: MeasurementScope::Node,
                counters: Vec::new(),
                ratios: Vec::new(),
                ratio_gaps: Vec::new(),
                properties: BTreeMap::new(),
            },
            first_used: None,
            last_used: last_used.map(Into::into),
        }
    }

    #[test]
    fn a_statement_gets_the_plan_that_it_used_last_and_never_one_of_another_user_or_node() {
        let statement = query("7", &[("userid", "10"), ("node", "a"), ("toplevel", "true")]);
        let own = |last_used| plan(query("7", &[("userid", "10"), ("node", "a")]), last_used);
        let (noon, one) = (Some("2020-01-01T12:00:00Z"), Some("2020-01-01T13:00:00Z"));
        let found = |plans: &[NativeRetainedPlan]| LastPlans::of(plans).used_by(&statement).map(|(at, _)| at);

        assert_eq!(found(&[own(noon), own(one), own(None)]), Some(1));
        assert_eq!(found(&[own(None)]), Some(0), "the only one");
        assert_eq!(found(&[own(one), own(one)]), None, "nobody knows which one came last");
        assert_eq!(found(&[own(None), own(None)]), None);
        let foreign = [
            plan(query("8", &[("userid", "10"), ("node", "a")]), one),
            plan(query("7", &[("userid", "11"), ("node", "a")]), one),
            plan(query("7", &[("userid", "10"), ("node", "b")]), one),
        ];
        assert_eq!(found(&foreign), None);
        assert_eq!(found(&[&foreign[..], &[own(noon)]].concat()), Some(3));
    }
}
