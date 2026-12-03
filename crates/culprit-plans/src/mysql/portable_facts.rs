//! Saved-wire presence of MySQL facts that numeric normalization can discard.

use crate::portable_shape::{FactScope, RawFact};

pub(crate) const RAW_CLAIMS: &[RawFact] = &[
    RawFact::present(FactScope::Operator, "estimated_filtered_percent"),
    RawFact::present(FactScope::Operator, "sort_merge_passes"),
    RawFact::present(FactScope::Operator, "rows_produced_per_join"),
    RawFact::present(FactScope::Plan, "sample_limit_rows"),
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        PortablePlan,
        admission::{BUILTIN_PLAN_FORMATS, PlanReadError, PlanRoster},
    };
    use culprit_core::{Engine, EngineRefusal, Plan, Roster};

    #[test]
    fn raw_mysql_percentage_claim_matches_the_typed_owner_before_normalization() {
        let baseline = crate::parse_plan(r#"{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders"}}"#).unwrap();
        let mut wire = serde_json::to_value(baseline).unwrap();
        let full = culprit_core::builtin_roster();
        let foreign = Roster::new([Engine::Postgres]).unwrap();
        let reader = PlanRoster::new(&full, BUILTIN_PLAN_FORMATS);
        let claim = RAW_CLAIMS[0];
        let ordinary = wire.to_string();
        assert!(!PortablePlan::from_wire(&ordinary).unwrap().carries(claim));

        wire["root"]["facts"]["estimated_filtered_percent"] = 25.into();
        let source = wire.to_string();
        let typed: Plan = serde_json::from_str(&source).unwrap();
        assert_eq!(typed.root.facts().estimated_filtered_percent, Some(25.0));
        assert!(foreign.admit_value(&typed).is_err());
        assert!(PortablePlan::from_wire(&source).unwrap().carries(claim));

        wire["engine"] = "mysql".into();
        let mut decodes = 0;
        reader.decode_portable(&wire.to_string(), |_, _| decodes += 1).unwrap();
        assert_eq!(decodes, 1);

        wire["engine"] = "postgres".into();
        wire["root"]["facts"]["estimated_filtered_percent"] = (-1).into();
        let invalid = wire.to_string();
        let typed: Plan = serde_json::from_str(&invalid).unwrap();
        assert!(typed.root.facts().estimated_filtered_percent.is_none());
        assert!(foreign.admit_value(&typed).is_ok());
        for text in [&source, &invalid] {
            assert!(matches!(
                reader.decode_portable(text, |step, _| panic!("entered {step:?}")),
                Err(PlanReadError::Refused(EngineRefusal::InvalidSource)),
            ));
        }
    }

    #[test]
    fn raw_mysql_reducers_cover_each_typed_claim() {
        use crate::portable_shape::raw_claim_tests::{NormalizationCase as Case, assert_normalization_claims};
        assert_normalization_claims(
            RAW_CLAIMS,
            vec![
                Case::number(FactScope::Operator, "estimated_filtered_percent"),
                Case::number(FactScope::Operator, "sort_merge_passes"),
                Case::number(FactScope::Operator, "rows_produced_per_join"),
                Case::number(FactScope::Plan, "sample_limit_rows"),
            ],
            &[Engine::Mysql],
        );
    }
}
