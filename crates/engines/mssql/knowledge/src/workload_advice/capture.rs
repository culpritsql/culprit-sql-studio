//! Query Store tuning observations from the four independently available SQL Server sources.
use super::{AutomaticTuningOption, QueryStoreScope, originals::*};
use crate::workload_advice::QueryStorePolicy;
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
            && rows.iter().map(TuningRow::evidence).all(|row| row.reader() == self && row.attribution_is_complete())
    }
}
fn attributed(scope: &QueryStoreScope) -> bool {
    scope.is_valid() && *scope != QueryStoreScope::Unknown
}

pub struct TuningRead {
    pub plan_scope: QueryStoreScope,
    pub parts: Vec<(TuningSource, Result<Option<TuningRows>>)>,
}
#[derive(Debug)]
pub struct TuningRows {
    pub rows: Vec<TuningRow>,
    pub unread_counts: Vec<culprit_model::coverage::UnreadCount>,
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
impl<'a> TuningEvidence<'a> {
    pub fn reader(self) -> TuningSource {
        match self {
            Self::Option(_) => TuningSource::Options,
            Self::Recommendation(_) => TuningSource::Recommendations,
            Self::ForcedPlan(_) => TuningSource::ForcedPlans,
            Self::Hint(_) => TuningSource::Hints,
        }
    }

    /// The history that the evidence belongs to, for what only counts within one.
    pub fn plan_scope(self) -> Option<&'a QueryStoreScope> {
        match self {
            Self::Recommendation(v) => Some(&v.plan_scope),
            Self::ForcedPlan(v) => Some(&v.plan_scope),
            Self::Option(_) | Self::Hint(_) => None,
        }
    }

    pub fn to_row(self) -> TuningRow {
        match self {
            Self::Option(v) => TuningRow::Option(v.clone()),
            Self::Recommendation(v) => TuningRow::Recommendation(Box::new(v.clone())),
            Self::ForcedPlan(v) => TuningRow::ForcedPlan(Box::new(v.clone())),
            Self::Hint(v) => TuningRow::Hint(Box::new(v.clone())),
        }
    }

    /// Embedded readers may supply their own labels. A declared native view
    /// can only identify its own row family, even when counts happen to agree.
    pub fn is_valid_for(self, source: &str) -> bool {
        culprit_model::ids::valid_evidence_key(source)
            && TuningSource::ALL
                .into_iter()
                .find(|reader| reader.source().name == source)
                .is_none_or(|reader| reader == self.reader())
            && self.is_valid()
    }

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

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{
        Counter, ResetMarker,
        plan::{DefinitionPayload, PayloadUnavailable},
    };

    fn sample_hint(hint: DefinitionPayload) -> NativeQueryHint {
        NativeQueryHint {
            hint_id: "7".into(),
            query_id: "11".into(),
            scope: QueryStoreScope::Local,
            hint,
            failures: Counter::new(0),
            last_failure_reason: None,
            native_source: Some(0),
            native_source_name: Some("USER".into()),
            reset: ResetMarker::Unknown,
        }
    }

    fn sample_recommendation(script: DefinitionPayload) -> NativeTuningRecommendation {
        NativeTuningRecommendation {
            plan_scope: QueryStoreScope::Local,
            name: "FLGP_1".into(),
            kind: "FORCE_LAST_GOOD_PLAN".into(),
            reason: Some("Regressed CPU".into()),
            state: Some("Active".into()),
            state_reason: None,
            score: Some(50),
            query_id: Some("11".into()),
            regressed: TuningPlanStatistics {
                plan_id: Some("100".into()),
                executions: Some(Counter::new(10)),
                aborted: Some(Counter::new(0)),
                avg_cpu_us: Some(500.0),
                stdev_cpu_us: Some(10.0),
            },
            recommended: TuningPlanStatistics {
                plan_id: Some("99".into()),
                executions: Some(Counter::new(10)),
                aborted: Some(Counter::new(0)),
                avg_cpu_us: Some(50.0),
                stdev_cpu_us: Some(5.0),
            },
            script,
            index: None,
            valid_since_without_offset: None,
            last_refresh_without_offset: None,
            applied_without_offset: None,
            valid_since_utc_estimate: None,
            applied_utc_estimate: None,
            last_execution_at: None,
            is_executable: Some(true),
            is_revertable: Some(true),
        }
    }

    #[test]
    fn only_a_hints_reader_can_claim_native_hint_rows_and_custom_labels_stay_distinct() {
        let hint =
            TuningRow::Hint(Box::new(sample_hint(DefinitionPayload::for_native_display("OPTION (MAXDOP 2)".into()))));
        let evidence = hint.evidence();
        for reader in TuningSource::ALL {
            let expected = reader == TuningSource::Hints;
            assert_eq!(evidence.is_valid_for(reader.source().name), expected);
            assert_eq!(reader.has_complete_attribution(&QueryStoreScope::Local, std::slice::from_ref(&hint)), expected,);
        }
        assert!(evidence.is_valid_for("embedded-hints"));
        assert!(!evidence.is_valid_for(""));
    }

    #[test]
    fn redact_for_grammar_strips_literals_from_query_hints_and_keeps_unavailable_unchanged() {
        let grammar = culprit_mssql_portable::PROFILE.grammar();
        let canary = "secret_hint_literal_991";
        let raw = format!("OPTION (OPTIMIZE FOR (@p = '{canary}'), MAXDOP 4)");
        let mut hint = sample_hint(DefinitionPayload::for_native_display(raw.clone()));
        assert!(hint.hint.is_valid());
        assert!(matches!(&hint.hint, DefinitionPayload::Available { text, .. } if text == &raw));
        hint.redact_for_grammar(grammar);
        assert!(valid_tuning_query_hint(&hint));
        let DefinitionPayload::Available { text, .. } = &hint.hint else {
            panic!("expected redacted available hint payload");
        };
        assert!(!text.contains(canary));
        assert_eq!(text, "…");

        let mut unavailable = sample_hint(DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized });
        unavailable.redact_for_grammar(grammar);
        assert_eq!(unavailable.hint, DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized });
    }

    #[test]
    fn redact_for_grammar_strips_literals_from_recommendations_and_keeps_unavailable_unchanged() {
        let grammar = culprit_mssql_portable::PROFILE.grammar();
        let canary = "secret_script_literal_774";
        let raw = format!("CREATE NONCLUSTERED INDEX [ix_a] ON [dbo].[t]([c]) WHERE [tag] = '{canary}'");
        let mut rec = sample_recommendation(DefinitionPayload::for_native_display(raw.clone()));
        assert!(rec.script.is_valid());
        assert!(matches!(&rec.script, DefinitionPayload::Available { text, .. } if text == &raw));
        rec.redact_for_grammar(grammar);
        assert!(valid_tuning_recommendation(&rec));
        let DefinitionPayload::Available { text, .. } = &rec.script else {
            panic!("expected redacted available script payload");
        };
        assert!(!text.contains(canary));
        assert!(text.contains("CREATE NONCLUSTERED INDEX"));

        let mut unavailable =
            sample_recommendation(DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected });
        unavailable.redact_for_grammar(grammar);
        assert_eq!(unavailable.script, DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected });
    }

    #[test]
    fn tuning_row_redact_for_grammar_delegates_to_hint_and_recommendation_and_leaves_option_and_forced_plan_intact() {
        let grammar = culprit_mssql_portable::PROFILE.grammar();
        let hint_canary = "row_hint_secret_123";
        let mut hint_row = TuningRow::Hint(Box::new(sample_hint(DefinitionPayload::for_native_display(format!(
            "OPTION (OPTIMIZE FOR (@x = '{hint_canary}'))"
        )))));
        hint_row.redact_for_grammar(grammar);
        let TuningRow::Hint(hint) = hint_row else { unreachable!() };
        let DefinitionPayload::Available { text, .. } = &hint.hint else { panic!("expected available hint") };
        assert!(!text.contains(hint_canary));

        let rec_canary = "row_rec_secret_456";
        let mut rec_row =
            TuningRow::Recommendation(Box::new(sample_recommendation(DefinitionPayload::for_native_display(format!(
                "EXEC sp_query_store_force_plan @query_id = 1, @note = '{rec_canary}'"
            )))));
        rec_row.redact_for_grammar(grammar);
        let TuningRow::Recommendation(rec) = rec_row else { unreachable!() };
        let DefinitionPayload::Available { text, .. } = &rec.script else { panic!("expected available script") };
        assert!(!text.contains(rec_canary));

        let option = AutomaticTuningOption {
            name: "FORCE_LAST_GOOD_PLAN".into(),
            desired: "ON".into(),
            actual: "ON".into(),
            reason: None,
        };
        let mut option_row = TuningRow::Option(option.clone());
        option_row.redact_for_grammar(grammar);
        let TuningRow::Option(after_option) = option_row else { unreachable!() };
        assert_eq!(after_option, option);

        let forced = NativeForcedPlan {
            plan_scope: QueryStoreScope::Local,
            query_id: "11".into(),
            plan_id: "99".into(),
            failures: Counter::new(2),
            last_failure_reason: Some("NO_PLAN".into()),
            last_execution_at: None,
            forcing: Some("MANUAL".into()),
            reset: ResetMarker::Unknown,
        };
        let mut forced_row = TuningRow::ForcedPlan(Box::new(forced.clone()));
        forced_row.redact_for_grammar(grammar);
        let TuningRow::ForcedPlan(after_forced) = forced_row else { unreachable!() };
        assert_eq!(*after_forced, forced);
    }
}
