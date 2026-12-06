//! Query Store tuning observations from the four independently available SQL Server sources.
use super::{AutomaticTuningOption, QueryStoreScope, originals::*};
use culprit_model::{Result, Source};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TuningSource {
    Options,
    Recommendations,
    ForcedPlans,
    Hints,
}
impl TuningSource {
    pub const ALL: [Self; 4] = [Self::Options, Self::Recommendations, Self::ForcedPlans, Self::Hints];
    pub fn source(self) -> &'static Source {
        match self {
            Self::Options => &TUNING_OPTIONS,
            Self::Recommendations => &TUNING_RECOMMENDATIONS,
            Self::ForcedPlans => &FORCED_PLANS,
            Self::Hints => &QUERY_HINTS,
        }
    }
    pub fn has_complete_attribution(self, scope: &QueryStoreScope, rows: &[TuningRow]) -> bool {
        (!matches!(self, Self::Recommendations | Self::ForcedPlans) || attributed(scope))
            && rows.iter().all(|row| row.evidence().attribution_is_complete())
    }
}
fn attributed(scope: &QueryStoreScope) -> bool {
    scope.is_valid() && *scope != QueryStoreScope::Unknown
}

pub struct TuningRead {
    pub plan_scope: QueryStoreScope,
    pub parts: Vec<(TuningSource, Result<Option<Vec<TuningRow>>>)>,
}
#[derive(Clone, Debug)]
pub enum TuningRow {
    Option(AutomaticTuningOption),
    Recommendation(Box<NativeTuningRecommendation>),
    ForcedPlan(Box<NativeForcedPlan>),
    Hint(Box<NativeQueryHint>),
}
impl TuningRow {
    pub fn evidence(&self) -> TuningEvidence<'_> {
        match self {
            Self::Option(v) => TuningEvidence::Option(v),
            Self::Recommendation(v) => TuningEvidence::Recommendation(v),
            Self::ForcedPlan(v) => TuningEvidence::ForcedPlan(v),
            Self::Hint(v) => TuningEvidence::Hint(v),
        }
    }

    pub fn redact_for_grammar(&mut self, grammar: &culprit_model::GrammarProfile) {
        match self {
            Self::Recommendation(v) => v.redact_for_grammar(grammar),
            Self::Hint(v) => v.redact_for_grammar(grammar),
            Self::Option(_) | Self::ForcedPlan(_) => {}
        }
    }
}
#[derive(Clone, Copy)]
pub enum TuningEvidence<'a> {
    Option(&'a AutomaticTuningOption),
    Recommendation(&'a NativeTuningRecommendation),
    ForcedPlan(&'a NativeForcedPlan),
    Hint(&'a NativeQueryHint),
}
impl TuningEvidence<'_> {
    pub fn key(self) -> String {
        match self {
            Self::Option(v) => format!("option:{}", v.name),
            Self::Recommendation(v) => tuning_scoped_key(&format!("recommendation:{}", v.name), &v.plan_scope),
            Self::ForcedPlan(v) => tuning_scoped_key(&format!("forced:{}:{}", v.query_id, v.plan_id), &v.plan_scope),
            Self::Hint(v) => tuning_scoped_key(&format!("hint:{}", v.hint_id), &v.scope),
        }
    }
    pub fn attribution_is_complete(self) -> bool {
        match self {
            Self::Option(_) => true,
            Self::Recommendation(v) => attributed(&v.plan_scope),
            Self::ForcedPlan(v) => attributed(&v.plan_scope),
            Self::Hint(v) => attributed(&v.scope),
        }
    }
    pub fn is_valid(self) -> bool {
        match self {
            Self::Option(v) => valid_tuning_option(v),
            Self::Recommendation(v) => valid_tuning_recommendation(v),
            Self::ForcedPlan(v) => valid_tuning_forced_plan(v),
            Self::Hint(v) => valid_tuning_query_hint(v),
        }
    }
}

pub const TUNING: Source = Source {
    name: crate::workload_advice::tuning::SOURCE,
    reads: culprit_model::key!("provider.mssql.source.tuning"),
    delivers: &[],
};

pub const TUNING_OPTIONS: Source = Source {
    name: crate::read_sources::query_store::TUNING_OPTIONS.id,
    reads: crate::read_sources::query_store::TUNING_OPTIONS.reads,
    delivers: &[],
};

pub const TUNING_RECOMMENDATIONS: Source = Source {
    name: crate::read_sources::query_store::TUNING_RECOMMENDATIONS.id,
    reads: crate::read_sources::query_store::TUNING_RECOMMENDATIONS.reads,
    delivers: &[],
};

pub const FORCED_PLANS: Source = Source {
    name: crate::read_sources::query_store::FORCED_PLANS.id,
    reads: crate::read_sources::query_store::FORCED_PLANS.reads,
    delivers: &[],
};

pub const QUERY_HINTS: Source = Source {
    name: crate::read_sources::query_store::QUERY_HINTS.id,
    reads: crate::read_sources::query_store::QUERY_HINTS.reads,
    delivers: &[],
};
