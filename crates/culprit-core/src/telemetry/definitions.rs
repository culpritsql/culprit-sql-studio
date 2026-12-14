//! Host-scoped definition identity and native plan redaction.
use super::{CollectionDescription, TelemetryRecord};
use culprit_model::{Result, error_detail::CollectionStop, plan::DefinitionPayload};
use culprit_protocol::query_definitions::{DefinitionSource, QueryDefinition};

#[cfg(test)]
#[path = "definitions/source_tests.rs"]
mod source_tests;

impl From<&QueryDefinition> for TelemetryRecord {
    fn from(definition: &QueryDefinition) -> Self {
        Self::QueryDefinition(definition.clone())
    }
}

impl<'a> TryFrom<&'a TelemetryRecord> for &'a QueryDefinition {
    type Error = culprit_model::Error;

    fn try_from(record: &'a TelemetryRecord) -> Result<Self> {
        match record {
            TelemetryRecord::QueryDefinition(definition) => Ok(definition),
            _ => Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error())),
        }
    }
}

impl DefinitionSource for CollectionDescription {
    fn scoped_definition(&self, domain: &'static str, identity: &impl serde::Serialize) -> Result<String> {
        if !self.is_partition_qualified() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        self.scoped_id(domain, identity)
    }
}

/// Redact original native plan text using a policy from the same checked view.
pub fn plan_in(raw: &str, policy: culprit_model::PlanPolicy) -> DefinitionPayload {
    culprit_plans::redact::redact_native_definition(raw, policy.plan_profile(), policy.grammar())
}

pub(crate) fn plan_for_profile(raw: &str, profile: &culprit_model::Profile) -> DefinitionPayload {
    culprit_plans::redact::redact_native_definition(raw, profile.plan, profile.grammar())
}

#[cfg(test)]
mod coverage_tests {
    use culprit_protocol::{DefinitionCoverage, ReferenceCoverage};

    #[test]
    fn informational_integrity_cannot_be_promoted_to_resolved_coverage() {
        let mut coverage = ReferenceCoverage {
            queries: DefinitionCoverage { required: 1, resolved: 0, unresolved: 1 },
            integrity_complete: true,
            ..Default::default()
        };
        assert!(coverage.is_valid());
        assert!(!coverage.complete);
        coverage.complete = true;
        assert!(!coverage.is_valid());
        coverage.queries = DefinitionCoverage { required: 1, resolved: 1, unresolved: 0 };
        assert!(coverage.is_valid());
        coverage.activity = Some(culprit_protocol::ActivityReferenceCoverage { observations: 1, complete: false });
        assert!(!coverage.is_valid(), "informational reference handling never bypasses the native Activity roster");
    }

    #[test]
    fn inconsistent_or_overflowed_reference_counts_cannot_attest_integrity() {
        for queries in [
            DefinitionCoverage { required: 1, resolved: 1, unresolved: 1 },
            DefinitionCoverage { required: 0, resolved: u32::MAX, unresolved: 1 },
        ] {
            let coverage = ReferenceCoverage { queries, integrity_complete: true, ..Default::default() };
            assert!(!coverage.is_valid());
        }
    }
}

#[cfg(test)]
mod grammar_payload_tests {
    use culprit_model::plan::DefinitionPayload;

    #[test]
    fn scoped_statement_payload_matches_saved_for_each_engine() {
        let quoted = (
            r#"SELECT '?', "quoted" FROM orders WHERE id = ?"#,
            "1b835cc442d37993e2a16199673d0a497d7c600d52ccca025a83a26362fe5f86",
        );
        let ambiguous = (
            r#"SELECT '?', "?" FROM orders WHERE id = ?"#,
            "cb7cabee5416796af52bdafe0cc35657baad97a0b53da4979dc337c738538033",
        );
        let mut expected = [
            (ambiguous, Some(false)),
            (quoted, None),
            (quoted, None),
            (ambiguous, None),
            (ambiguous, None),
            (quoted, None),
        ]
        .into_iter();
        for owner in culprit_portable_roster::builtin_roster().engines() {
            let text = "SELECT 'sample', \"quoted\" FROM orders WHERE id = 42";
            let ((redacted, digest), recompile_on_execution) = expected.next().unwrap();
            assert_eq!(
                DefinitionPayload::sql_with_grammar(text, owner.grammar()),
                DefinitionPayload::Available {
                    text: redacted.to_owned(),
                    sha256: culprit_model::Digest::parse(digest).unwrap(),
                    redaction_version: culprit_model::plan::REDACTION_VERSION,
                    recompile_on_execution,
                },
                "{owner:?}"
            );
        }
        assert!(expected.next().is_none());
    }
}
