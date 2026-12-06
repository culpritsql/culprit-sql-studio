//! Scalar replay and recompilation run only in the admitted disposable fixture. They qualify the experiment,
//! not automatic production replay or a causal verdict from a cache lifetime/count or representation difference.
use super::*;
use crate::test_support::{OwnedSourceFixture, verify_owned_source};
use culprit_model::{Severity, plan::PlanParameterComparison};

#[cfg(feature = "native-test-support")]
pub(crate) mod archive_control;
#[cfg(feature = "native-test-support")]
pub(crate) mod grant_archive;
mod grant_control;
pub(crate) mod probe;
#[cfg(test)]
pub(crate) mod retained;
#[cfg(feature = "native-test-support")]
use probe::CacheExpectation;
pub(crate) use probe::SettledScalarActor;
use probe::{IndexCoverage, Probe};

#[derive(Clone, Copy)]
pub enum ParameterValues {
    Same,
    Different,
}
pub fn assert_context(run: &RecordedRun, expected: ParameterValues) {
    let different = matches!(expected, ParameterValues::Different);
    let context = run.plan.facts().parameter_context.as_ref().expect("selected actual native parameter context");
    let [parameter] = context.parameters.as_slice() else { panic!("one exact scalar native parameter") };
    assert_eq!(parameter.data_type.as_deref(), Some("int"));
    assert_eq!(parameter.integer_values_equal, Some(!different));
    assert_eq!(
        parameter.comparison,
        if different {
            PlanParameterComparison::DifferentRepresentation
        } else {
            PlanParameterComparison::SameRepresentation
        }
    );
    if different {
        assert_eq!(context.retrieved_from_cache, Some(true), "the native statement must report reuse");
    }
    for insight in
        native_insights(&run.plan).items.iter().filter(|insight| insight.rule.as_str() == "parameter-context")
    {
        assert_eq!(insight.severity, Severity::Low);
        assert_eq!(insight.impact, 0.0);
        assert!(insight.fix_sql.is_none(), "retained co-occurrence does not authorize forcing or recompilation");
    }
}
