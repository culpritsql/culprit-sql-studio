//! Attach SQL Server session work and both paid qualification phases to captured client metrics.
use crate::telemetry::{MssqlQualificationReadWork, NativeSessionReadWork, ReadPhaseAccounting, ReadWorkMetrics};
use culprit_mssql::resources::session_read::{
    SourceSessionWork,
    qualification::{CapturedRead, Phase, Qualification},
};
use culprit_read::ClientReadMetrics;

pub fn bind_reader_work(metrics: CapturedRead<ClientReadMetrics>) -> ReadWorkMetrics {
    ReadWorkMetrics {
        native_session_work: metrics
            .session
            .map(|session| Box::new(NativeSessionReadWork::mssql(session.map_qualification(bind_qualification)))),
        ..metrics.client.into()
    }
}
fn bind_qualification(proof: Qualification<ClientReadMetrics>) -> MssqlQualificationReadWork {
    MssqlQualificationReadWork {
        aggregate_budget: proof.aggregate_budget,
        preparation: bind_phase(proof.preparation),
        observer: bind_phase(proof.observer),
    }
}
fn bind_phase(phase: Phase<ClientReadMetrics>) -> ReadPhaseAccounting {
    ReadPhaseAccounting {
        queries: phase.queries,
        metrics: Box::new(ReadWorkMetrics::from_mssql_session(phase.client, phase.session)),
        session_setup: Box::new(phase.session_setup.into()),
    }
}

/// Apply the archive's original size and preview rules before the held reader transfers to the source phase.
pub fn admit_qualification_phase(mut phase: Phase<ClientReadMetrics>) -> Option<Phase<ClientReadMetrics>> {
    restrict_templates(&mut phase.client, phase.session.clone())?;
    restrict_templates(&mut phase.session_setup, None)?;
    Some(phase)
}
fn restrict_templates(client: &mut ClientReadMetrics, session: Option<SourceSessionWork>) -> Option<()> {
    let source = ReadWorkMetrics::from_mssql_session(client.clone(), session);
    client.templates = source.summary(None).ok()?.templates;
    client.is_valid().then_some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::plan::{DefinitionPayload, digest};
    use culprit_mssql::resources::session_read::{MssqlSessionReadWork, NativeReadSettlement, NativeReadWorkIssue};
    use culprit_protocol::ReadQueryMetrics;

    #[test]
    fn bind_reader_work_preserves_settlement_and_restricts_statement_previews_in_summary() {
        let roster = culprit_portable_roster::builtin_subset(&[crate::engine_ids::MSSQL]).unwrap();
        let owner = crate::test_support::engine(&roster, &crate::engine_ids::MSSQL);
        let metric = ReadQueryMetrics {
            template_id: digest(b"SELECT @P1 AS label"),
            statement: DefinitionPayload::sql_with_grammar("SELECT @P1 AS label", owner.grammar()),
            completed_tasks: 2,
            failures: 0,
            timeouts: 0,
            cancellations: 0,
            unconfirmed_cancellations: 0,
            stop_causes: vec![],
            rows_decoded: "2".into(),
            charged_value_bytes: "32".into(),
            client_elapsed_ms: 1.5,
        };
        let settled = bind_reader_work(CapturedRead {
            client: ClientReadMetrics {
                connection_work: None,
                active_tasks: 0,
                untracked_tasks: 0,
                templates: vec![metric.clone()],
            },
            session: None,
        });
        assert!(settled.is_valid());
        assert!(!settled.has_unconfirmed_work());
        let summary = settled.summary(None).unwrap();
        let summary_json = serde_json::to_value(&summary).unwrap();
        assert_eq!(summary_json["templates"].as_array().unwrap().len(), 1);
        assert_eq!(summary_json["templates"][0]["statement"]["state"], "unavailable");
        assert!(!serde_json::to_string(&summary).unwrap().contains("SELECT @P1 AS label"));

        let unconfirmed_session = bind_reader_work(CapturedRead {
            client: ClientReadMetrics {
                connection_work: None,
                active_tasks: 0,
                untracked_tasks: 0,
                templates: vec![metric],
            },
            session: Some(MssqlSessionReadWork {
                qualification_work: None,
                settlement: NativeReadSettlement::Unconfirmed,
                issue: Some(NativeReadWorkIssue::MissingFinalObservation),
                interval: None,
            }),
        });
        assert!(unconfirmed_session.is_valid());
        assert!(unconfirmed_session.has_unconfirmed_work());
    }
}
