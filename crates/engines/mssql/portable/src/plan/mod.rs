//! SQL Server's pure Showplan, deadlock and Extended Events formats.

use culprit_model::{
    Error, ErrorCode, ErrorDetail, Result,
    error_detail::CollectionStop,
    plan::{Claim, CodecRegistration, DeadlockRegistration, EventRegistration, PlanContributions, Probe},
};

mod catalog_identity;
mod conversion;
mod event_types;
mod native;
mod native_clock;
mod ownership;
mod parameter_types;
mod rules;
mod shape;
mod type_schema;
mod view;

pub mod page_server_io;
pub mod showplan;
pub mod sql;
pub mod xml;

#[cfg(feature = "plan-codecs")]
mod codecs;
#[cfg(feature = "plan-codecs")]
pub mod deadlocks;
#[cfg(feature = "plan-codecs")]
pub mod events;
#[cfg(feature = "plan-codecs")]
mod parser;
#[cfg(feature = "plan-codecs")]
mod xel;
#[cfg(feature = "plan-codecs")]
mod xml_failure;

pub use catalog_identity::{MssqlCatalogIndexColumn, MssqlObjectIdentity};

/// Portable operator tree with its SQL Server statement facts.
pub type MssqlPlan = culprit_model::plan::PlanWire<MssqlPlanFacts>;
pub use conversion::{convert_calls, convert_operands, converts_column, is_column_operand};
pub use event_types::*;
pub use native::MssqlPlanFacts;
pub use ownership::claim_portable_plan;
pub use page_server_io::{PlanPageServerIo, PlanPageServerIoIssue, PlanPageServerMetric};
pub use parameter_types::redact as redact_parameter_type;
#[cfg(feature = "plan-codecs")]
pub use parser::*;
pub use rules::{
    ConversionEffect, ConversionEvidence, LookupReadComparison, MismatchAdvice, MssqlPlanRule,
    RetainedParameterMechanism, StaleIndexStatistics, conversion_evidence, current_conversions, lookup_read_comparison,
    mismatch_fix, original_indexed_view_input, retained_parameter_mechanism, stale_index_statistics,
    stale_index_statistics_detail,
};
pub use type_schema::*;
#[cfg(feature = "plan-codecs")]
pub use xml_failure::XmlFailure;

pub type OwnerFacts = MssqlPlanFacts;
#[cfg(all(test, feature = "plan-codecs"))]
type OwnerPlan = culprit_model::plan::PlanWire<OwnerFacts>;

pub const PLAN_HOOKS: Option<&'static PlanContributions<OwnerFacts>> = Some(&PlanContributions {
    compare_runtime_inputs: Some(compare_native_inputs),
    insights: rules::contribute,
    view: view::contribute,
});

fn compare_native_inputs(
    before: culprit_model::plan::NativeOperand<'_, OwnerFacts>,
    after: culprit_model::plan::NativeOperand<'_, OwnerFacts>,
) -> culprit_model::plan::NativeRuntimeInputRelation {
    #[cfg(feature = "plan-codecs")]
    {
        runtime_input_relation(before, after)
    }
    #[cfg(not(feature = "plan-codecs"))]
    {
        let _ = (before, after);
        culprit_model::plan::NativeRuntimeInputRelation::Unavailable
    }
}

pub const CODEC_SHOWPLAN_XML: CodecRegistration<OwnerFacts> = CodecRegistration {
    tag: "showplan-xml",
    label: culprit_model::catalog_key!("engine.plans.format.showplan_xml"),
    priority: 1,
    detect: detect_showplan,
    preflight: |probe| shape::require_operator_depth(probe.document),
    codec: {
        #[cfg(feature = "plan-codecs")]
        {
            Some(&codecs::Showplan)
        }
        #[cfg(not(feature = "plan-codecs"))]
        {
            None
        }
    },
};

pub const DEADLOCK_DEADLOCK_XML: DeadlockRegistration = DeadlockRegistration {
    tag: "deadlock-xml",
    priority: 0,
    detect: detect_deadlock,
    codec: {
        #[cfg(feature = "plan-codecs")]
        {
            Some(&codecs::DeadlockXml)
        }
        #[cfg(not(feature = "plan-codecs"))]
        {
            None
        }
    },
};

pub const EVENT_XEL: EventRegistration<ExtendedEventsBatch> = EventRegistration {
    tag: "xel",
    codec: {
        #[cfg(feature = "plan-codecs")]
        {
            Some(&codecs::EventsXel)
        }
        #[cfg(not(feature = "plan-codecs"))]
        {
            None
        }
    },
};

pub const EVENT_XML: EventRegistration<ExtendedEventsBatch> = EventRegistration {
    tag: "xml",
    codec: {
        #[cfg(feature = "plan-codecs")]
        {
            Some(&codecs::EventsXml)
        }
        #[cfg(not(feature = "plan-codecs"))]
        {
            None
        }
    },
};

fn detect_showplan(probe: &Probe<'_>) -> Result<Claim> {
    let candidate = probe.document.trim_start();
    Ok(if candidate.starts_with('<') && candidate.contains("ShowPlanXML") { Claim::Match } else { Claim::NoMatch })
}

fn detect_deadlock(text: &str) -> Claim {
    let text = text.trim();
    if text.starts_with('<') || text.contains("<deadlock") { Claim::Match } else { Claim::NoMatch }
}

fn mssql_owner(id: &culprit_model::EngineId) -> bool {
    *id == crate::ID
}

fn invalid_data() -> Error {
    Error::new(ErrorCode::QueryFailed, culprit_model::t!("collection.invalid_source"))
        .with_detail(ErrorDetail::CollectionStopped(CollectionStop::InvalidPage))
}

#[cfg(all(test, feature = "plan-codecs"))]
mod test_support;

#[cfg(test)]
mod registration_tests {
    use super::*;

    #[test]
    fn detectors_and_priorities_are_present_in_both_feature_states() {
        let xml = "<ShowPlanXML/>";
        let probe = Probe::new(xml, xml, xml, xml, true).unwrap();
        assert!(matches!((CODEC_SHOWPLAN_XML.detect)(&probe), Ok(Claim::Match)));
        assert_eq!(CODEC_SHOWPLAN_XML.priority, 1);
        assert!((CODEC_SHOWPLAN_XML.preflight)(&probe).is_ok());
        assert_eq!(CODEC_SHOWPLAN_XML.codec.is_some(), cfg!(feature = "plan-codecs"));

        assert!(matches!((DEADLOCK_DEADLOCK_XML.detect)("<deadlock/>"), Claim::Match));
        assert_eq!(DEADLOCK_DEADLOCK_XML.priority, 0);
        assert_eq!(DEADLOCK_DEADLOCK_XML.codec.is_some(), cfg!(feature = "plan-codecs"));

        assert_eq!((EVENT_XEL.tag, EVENT_XML.tag), ("xel", "xml"));
        assert_eq!(EVENT_XEL.codec.is_some(), cfg!(feature = "plan-codecs"));
        assert_eq!(EVENT_XML.codec.is_some(), cfg!(feature = "plan-codecs"));
    }
}
