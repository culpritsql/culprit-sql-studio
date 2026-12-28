use culprit_core::telemetry::{publication::observation, *};

mod tests;

mod database_counter_tests {
    use super::*;
    #[test]
    fn selected_database_public_observation_retains_scope_counts_and_role_without_recovery_owned_proof() {
        let (source, _) =
            crate::capture_fixtures::performance_counters::database::database_performance_counter_evidence(
                crate::capture_fixtures::performance_counters::database::DatabasePerformanceCounterCase::Exact,
            );
        let public = observation(&source).unwrap();
        assert_eq!(public["kind"], "database-performance-counters-context");
        assert_eq!(public["data"]["database_writable"], true);
        assert_eq!(public["data"]["snapshot"]["records"], 1);
        let text = serde_json::to_string(&public).unwrap();
        for private in [
            "native_database",
            "private-database-guid-canary",
            "private-fork-guid-canary",
            "private-file-guid-canary",
            "private-process-canary",
        ] {
            assert!(!text.contains(private));
        }
    }
}

mod suspect_page_tests {
    use super::*;

    use crate::capture_fixtures::suspect_pages::SuspectPageHistoryCase;
    #[test]
    fn each_retained_history_state_has_a_curated_header_without_private_native_authority() {
        for case in SuspectPageHistoryCase::ALL {
            let (source, _) = crate::capture_fixtures::suspect_pages::suspect_page_history_evidence(case);
            let public = observation(&source).unwrap();
            assert_eq!(public["kind"], "suspect-pages-context");
            assert_eq!(
                public["data"]["snapshot"],
                serde_json::to_value(source.observation.snapshot().unwrap()).unwrap()
            );
            assert_eq!(public["data"]["database_writable"], true);
            let fields = public["data"].as_object().unwrap();
            assert_eq!(fields.len(), 2);
            assert!(fields.contains_key("snapshot") && fields.contains_key("database_writable"));
            assert!(serde_json::from_value::<SourceObservation>(public.clone()).is_err());
            let text = public.to_string();
            for private in [
                "native_database",
                "private-database-guid-canary",
                "private-fork-guid-canary",
                "private-file-guid-canary",
                "private-process-canary",
            ] {
                assert!(!text.contains(private), "{case:?}: {private}");
            }
        }
    }
    #[test]
    fn selected_counter_and_history_public_discriminators_stay_distinct_with_identical_private_dto_shape() {
        let (counter, _) =
            crate::capture_fixtures::performance_counters::database::database_performance_counter_evidence(
                crate::capture_fixtures::performance_counters::database::DatabasePerformanceCounterCase::Exact,
            );
        let (history, _) =
            crate::capture_fixtures::suspect_pages::suspect_page_history_evidence(SuspectPageHistoryCase::Active);
        let counter = observation(&counter).unwrap();
        let history = observation(&history).unwrap();
        assert_eq!(counter["kind"], "database-performance-counters-context");
        assert_eq!(history["kind"], "suspect-pages-context");
        assert_ne!(counter["data"]["snapshot"]["dataset"], history["data"]["snapshot"]["dataset"]);
        assert_eq!(
            counter["data"].as_object().unwrap().keys().collect::<Vec<_>>(),
            history["data"].as_object().unwrap().keys().collect::<Vec<_>>()
        );
    }
}

mod table_memory_tests {
    use super::*;
    use crate::capture_fixtures::table_memory::TableMemoryCase;
    use crate::capture_fixtures::table_memory::table_memory_evidence;
    #[test]
    fn public_selected_table_context_keeps_exact_target_digest_not_private_member_epoch_proof() {
        for case in TableMemoryCase::ALL {
            let (source, _) = table_memory_evidence(case);
            let SourceObservation::Snapshot {
                snapshot,
                header: None,
                scope:
                    Some(culprit_core::facts::EngineFact::Mssql(crate::capture_fixtures::MssqlFact::TableMemoryScope {
                        target,
                        metadata,
                        database_writable,
                    })),
            } = &source.observation
            else {
                panic!()
            };
            let public = observation(&source).unwrap();
            assert_eq!(public["kind"], "table-memory-context");
            assert_eq!(public["data"]["target_key"], target.key().unwrap());
            assert_eq!(public["data"]["metadata"], serde_json::to_value(metadata).unwrap());
            assert_eq!(public["data"]["snapshot"], serde_json::to_value(snapshot).unwrap());
            assert_eq!(public["data"]["database_writable"], *database_writable);
            assert_eq!(public["data"].as_object().unwrap().len(), 4);
            assert!(serde_json::from_value::<SourceObservation>(public.clone()).is_err());
            for private in [
                "private-machine-canary",
                "private-instance-canary",
                "private-process-and-database-canary",
                "created_without_offset",
                "object_id",
                "native_database",
            ] {
                assert!(!public.to_string().contains(private), "{case:?}: {private}");
            }
        }
    }
}

mod group_replication_tests {
    use super::*;
    #[test]
    fn native_group_context_publication_keeps_counts_and_layout_but_withholds_native_group_and_process_proof() {
        for case in crate::capture_fixtures::group_replication::GroupReplicationCase::ALL {
            let (source, _) = crate::capture_fixtures::group_replication::group_replication_evidence(case);
            let public = observation(&source).unwrap();
            assert_eq!(public["kind"], "group-replication-context");
            assert_eq!(
                public["data"]["snapshot"],
                serde_json::to_value(source.observation.snapshot().unwrap()).unwrap()
            );
            let text = serde_json::to_string(&public).unwrap();
            for private in [
                "aaaaaaaa-0000-4000-8000-000000000001",
                "bbbbbbbb-0000-4000-8000-000000000002",
                "private-observer-process-canary",
            ] {
                assert!(!text.contains(private));
            }
        }
    }
}

mod hyperscale_tests {
    use super::*;
    #[test]
    fn selected_replication_public_context_keeps_coverage_and_role_but_withholds_original_native_scope() {
        for case in [
            crate::capture_fixtures::replication::ReplicationCase::MssqlHyperscale,
            crate::capture_fixtures::replication::ReplicationCase::MssqlHyperscaleUnavailable,
        ] {
            let (source, _) = crate::capture_fixtures::replication::replication_evidence(case);
            let public = observation(&source).unwrap();
            assert_eq!(public["kind"], "mssql-replication-context");
            assert_eq!(
                public["data"]["snapshot"],
                serde_json::to_value(source.observation.snapshot().unwrap()).unwrap()
            );
            assert_eq!(public["data"]["database_writable"], true);
            assert!(public["data"].get("scope").is_none());
            assert!(!public.to_string().contains("91487244-730d-4b83-8e49-d482241c7288"));
            assert!(serde_json::from_value::<SourceObservation>(public).is_err());
        }
    }
}

mod galera_tests {
    use super::*;
    #[test]
    fn native_group_context_publication_keeps_counts_and_layout_but_withholds_native_group_and_process_proof() {
        for case in crate::capture_fixtures::galera::GaleraCase::ALL {
            let (source, _) = crate::capture_fixtures::galera::galera_evidence(case);
            let public = observation(&source).unwrap();
            assert_eq!(public["kind"], "galera-context");
            assert_eq!(
                public["data"]["snapshot"],
                serde_json::to_value(source.observation.snapshot().unwrap()).unwrap()
            );
            let text = serde_json::to_string(&public).unwrap();
            for private in [
                "aaaaaaaa-0000-4000-8000-000000000001",
                "bbbbbbbb-0000-4000-8000-000000000002",
                "private-galera-process-canary",
                "iFL88RG7XPipmQ5HOnA9iLqJw6w=",
                "mariadb-server-uid",
            ] {
                assert!(!text.contains(private));
            }
        }
    }
}

mod pool_settings_tests {
    use super::*;
    #[test]
    fn curated_pool_settings_context_keeps_original_coverage_but_withholds_member_guid_scope() {
        let (source, _) = crate::capture_fixtures::pool_settings::pool_settings_evidence(
            crate::capture_fixtures::pool_settings::PoolSettingsCase::Exact,
        );
        let value = observation(&source).unwrap();
        assert_eq!(value["kind"], "mssql-pool-settings-context");
        assert!(value["data"].get("membership").is_none());
        assert_eq!(value["data"]["snapshot"], serde_json::to_value(source.observation.snapshot().unwrap()).unwrap());
        assert!(!value.to_string().contains("11111111-1111-1111-1111-111111111111"));
        assert!(serde_json::from_value::<SourceObservation>(value).is_err());
    }
}

mod pool_operational_tests;

mod readable_resource_tests {
    use culprit_mssql::resources::readable_history::{
        MSSQL_READABLE_RESOURCE_HISTORY_SOURCE, MssqlReadableResourceHistory,
    };

    use culprit_protocol::{NativeReadContext, SampleHistoryDescription, SourcePartition};

    use super::*;
    #[test]
    fn readable_history_public_context_keeps_role_and_unknowns_without_native_reader_authority() {
        let mut database = culprit_model::DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::MSSQL,
            "shop",
            "fixture.invalid",
            1433,
            None,
        );
        database.incarnation = Some("11111111-1111-1111-1111-111111111111".into());
        let history = SampleHistoryDescription {
            from: "2020-01-01T06:00:00Z".into(),
            until: "2020-01-01T06:01:00Z".into(),
            observed_at: "2020-01-01T06:02:00Z".into(),
            available_from: None,
            available_until: None,
            expected_samples: 0,
            nominal_period_ms: Some(15000),
        };
        let native = SourceObservation::engine_retained_samples(
            history.clone(),
            crate::capture_fixtures::MssqlFact::MssqlReadableResources(Box::new(MssqlReadableResourceHistory {
                history,
                current_reader: Box::new(NativeReadContext {
                    target: database.clone().into(),
                    partition: SourcePartition::InstanceLocal { member: None, epoch: Some("a".repeat(64)) },
                    observed_from: "2020-01-01T06:02:00Z".into(),
                    observed_until: "2020-01-01T06:02:00Z".into(),
                    database_writable: Some(false),
                }),
                observed_role: None,
            })),
        );
        let source = CollectionDescription {
            target: database.into(),
            partition: SourcePartition::Target,
            source: MSSQL_READABLE_RESOURCE_HISTORY_SOURCE.into(),
            continuity: culprit_model::SourceContinuity::Unverified,
            observation: native,
        };
        let public = observation(&source).unwrap();
        assert_eq!(public["kind"], "mssql-readable-resources-context");
        assert!(public["data"]["observed_role"].is_null());
        assert_eq!(public["data"]["limitations"].as_array().unwrap().len(), 4);
        let text = public.to_string();
        for field in ["current_reader", "process_epoch", "database_writable", "11111111-1111-1111-1111-111111111111"] {
            assert!(!text.contains(field));
        }
        assert!(!text.contains(&"a".repeat(64)));
        assert!(serde_json::from_value::<SourceObservation>(public).is_err());
    }
}

mod collector_connection_tests {
    use super::*;

    #[test]
    fn collector_control_projection_keeps_client_clocks_and_no_native_admission_authority() {
        let (source, _) = crate::capture_fixtures::collector_connections::collector_connection_evidence(
            crate::capture_fixtures::collector_connections::CollectorConnectionCase::MissingRecorder,
        );
        let SourceObservation::CollectorConnection(original) = &source.observation else { panic!() };
        let public = observation(&source).unwrap();
        assert_eq!(public["kind"], "collector-connection-context");
        assert_eq!(public["data"]["attempt"], serde_json::to_value(&original.attempt).unwrap());
        assert_eq!(public["data"]["snapshot_sha256"], original.snapshot_sha256);
        assert_eq!(public["data"]["collector_started_at"], original.observed_from);
        assert_eq!(public["data"]["collector_finished_at"], original.observed_until);
        assert_eq!(public["data"].as_object().unwrap().len(), 4);
        for field in
            ["target", "partition", "member", "epoch", "database_writable", "native", "observed_from", "observed_until"]
        {
            assert!(public["data"].get(field).is_none(), "{field}");
        }
        assert!(serde_json::from_value::<SourceObservation>(public).is_err());
        assert!(source.activity_read_context().is_err());
        assert!(source.snapshot_read_context().is_err());
        assert!(!source.is_partition_qualified());
        assert!(source.target.database().is_none());
    }
}

mod snapshot_acquisition_tests;
