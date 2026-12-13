//! Attach SQL Server session work and both paid qualification phases to captured client metrics.
use crate::telemetry::{MssqlQualificationReadWork, NativeSessionReadWork, ReadPhaseAccounting, ReadWorkMetrics};
use culprit_mssql::resources::session_read::qualification::{CapturedRead, Phase, Qualification};
use culprit_protocol::read_metrics::ClientReadMetrics;
use culprit_protocol::read_metrics::NativeWork;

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
        metrics: Box::new(ReadWorkMetrics {
            native_session_work: phase
                .session
                .map(|session| Box::new(NativeSessionReadWork::mssql(session.into_unqualified()))),
            ..phase.client.into()
        }),
        session_setup: Box::new(phase.session_setup.into()),
    }
}

/// Apply the archive's original size and preview rules before the held reader transfers to the source phase.
pub fn admit_qualification_phase(phase: Phase<ClientReadMetrics>) -> Option<Phase<ClientReadMetrics>> {
    phase.admit(ClientReadMetrics::is_valid, ClientReadMetrics::restricted, |session| {
        NativeSessionReadWork::mssql(session.clone().into_unqualified()).summary(None).is_ok()
    })
}

#[cfg(test)]
mod tests {
    use super::bind_reader_work;
    use culprit_model::{
        DatabaseIdentity, NativeActivityIdentity,
        plan::{DefinitionPayload, digest},
    };
    use culprit_mssql::resources::session_read::{
        MssqlSessionReadInterval, MssqlSessionReadPoint, MssqlSessionReadWork, NativeReadSettlement,
        NativeReadWorkIssue,
        qualification::{CapturedRead, Phase, Qualification},
    };
    use culprit_protocol::read_metrics::ClientReadMetrics;
    use culprit_protocol::{CollectionBudget, NativeReadContext, ReadQueryMetrics, SourcePartition};

    fn empty_client() -> ClientReadMetrics {
        ClientReadMetrics { connection_work: None, active_tasks: 0, untracked_tasks: 0, templates: vec![] }
    }

    fn interval(session_id: &str, final_ordinal: u32) -> MssqlSessionReadInterval {
        let database = DatabaseIdentity::server(
            culprit_mssql::ID,
            "sample",
            "fixture.invalid",
            1433,
            Some("db-incarnation".into()),
        );
        MssqlSessionReadInterval {
            context: NativeReadContext {
                target: database.into(),
                partition: SourcePartition::Target,
                database_writable: Some(true),
                observed_from: "2020-01-01T06:00:00Z".into(),
                observed_until: "2020-01-01T06:00:01Z".into(),
            },
            session: NativeActivityIdentity { id: session_id.into(), generation: "2020-01-01T05:00:00".into() },
            reader_generation: "1".into(),
            initial: MssqlSessionReadPoint {
                query_ordinal: 0,
                cpu_ms: Some("10".into()),
                reads: Some("20".into()),
                logical_reads: Some("30".into()),
                dirty_marks: Some("0".into()),
                memory_pages: Some("2".into()),
            },
            latest: Some(MssqlSessionReadPoint {
                query_ordinal: final_ordinal,
                cpu_ms: Some("12".into()),
                reads: Some("24".into()),
                logical_reads: Some("40".into()),
                dirty_marks: Some("0".into()),
                memory_pages: Some("2".into()),
            }),
        }
    }

    #[test]
    fn captured_read_serializes_identically_to_bound_core_read_work() {
        let unqualified = CapturedRead::unqualified(
            empty_client(),
            Some(MssqlSessionReadWork {
                qualification_work: None,
                settlement: NativeReadSettlement::Unconfirmed,
                issue: Some(NativeReadWorkIssue::NativeScopeUnqualified),
                interval: None,
            }),
        );
        let bound_unqualified = bind_reader_work(unqualified.clone());
        assert_eq!(serde_json::to_value(&unqualified).unwrap(), serde_json::to_value(&bound_unqualified).unwrap());

        let qualified = CapturedRead {
            client: empty_client(),
            session: Some(MssqlSessionReadWork {
                qualification_work: Some(Box::new(Qualification {
                    aggregate_budget: CollectionBudget::default(),
                    preparation: Phase {
                        queries: 2,
                        client: empty_client(),
                        session: Some(MssqlSessionReadWork {
                            qualification_work: None,
                            settlement: NativeReadSettlement::Quiescent,
                            issue: None,
                            interval: Some(Box::new(interval("51", 2))),
                        }),
                        session_setup: empty_client(),
                    },
                    observer: Phase {
                        queries: 1,
                        client: empty_client(),
                        session: Some(MssqlSessionReadWork {
                            qualification_work: None,
                            settlement: NativeReadSettlement::Quiescent,
                            issue: None,
                            interval: Some(Box::new(interval("52", 1))),
                        }),
                        session_setup: empty_client(),
                    },
                })),
                settlement: NativeReadSettlement::Quiescent,
                issue: None,
                interval: Some(Box::new(interval("51", 3))),
            }),
        };
        let bound_qualified = bind_reader_work(qualified.clone());
        assert_eq!(serde_json::to_value(&qualified).unwrap(), serde_json::to_value(&bound_qualified).unwrap());
    }

    #[test]
    fn bind_reader_work_preserves_settlement_and_restricts_statement_previews_in_summary() {
        let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
        let owner = crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL);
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
