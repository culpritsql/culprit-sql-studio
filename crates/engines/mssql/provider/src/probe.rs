pub(crate) use culprit_mssql_knowledge::probe::reads::*;

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use culprit_model::Capability;
    use culprit_mssql_knowledge::platform::Deployment;

    pub(crate) fn probe(engine_edition: i64, rds: bool) -> Probe {
        Probe {
            version: "16.0.4135.4".into(),
            major: 16,
            edition: "Standard Edition (64-bit)".into(),
            engine_edition,
            database: "shop".into(),
            data_bytes: None,
            can_view_database_state: Some(true),
            can_view_server_state: Some(false),
            can_showplan: Some(true),
            can_view_definition: Some(true),
            login: "admin".into(),
            user: "dbo".into(),
            started_at: None,
            query_store: QueryStoreProbe::Failed(crate::read::invalid_data()),
            deployment: Deployment::from_observation(engine_edition, None, rds, None),
        }
    }

    #[test]
    fn table_type_catalog_grammar_follows_observed_native_support() {
        for major in [0, 11, 12, 13, 16, 17] {
            let mut boxed = probe(2, false);
            boxed.major = major;
            assert_eq!(boxed.supports_current_type_schema(), major >= 13);
            for edition in [ENGINE_EDITION_AZURE_SQL_DATABASE, ENGINE_EDITION_MANAGED_INSTANCE] {
                let mut managed = probe(edition, false);
                managed.major = major;
                assert!(managed.supports_current_type_schema());
            }
        }
    }

    // RDS keeps its rdsadmin database; its settings live in a DB parameter group, so the cloud has to be known.
    #[test]
    fn rds_is_told_apart_from_a_server_you_manage() {
        assert_eq!(probe(2, true).platform(), Some(culprit_model::Platform::AmazonRds));
        assert_eq!(probe(3, false).platform(), None);
        assert_eq!(
            probe(ENGINE_EDITION_AZURE_SQL_DATABASE, false).platform(),
            Some(culprit_model::Platform::AzureSqlDatabase)
        );
        assert_eq!(probe(2, true).product(), "SQL Server 2022");
    }

    #[test]
    fn native_secondary_capture_uses_query_store_instead_of_falling_back_to_the_local_cache() {
        let mut source = probe(ENGINE_EDITION_AZURE_SQL_DATABASE, false);
        source.query_store = QueryStoreProbe::Present(QueryStoreState {
            actual: "READ_CAPTURE_SECONDARY".into(),
            options: Default::default(),
        });
        assert!(source.query_store_readable());
        let (available, missing) = expected_capabilities(&source);
        assert!(available.contains(&Capability::IntervalHistory));
        assert!(!available.contains(&Capability::PlanCache));
        assert!(!missing.iter().any(|missing| missing.capability == Capability::IntervalHistory));

        let QueryStoreProbe::Present(qs) = &mut source.query_store else { unreachable!() };
        qs.actual = "FUTURE_MODE".into();
        assert!(!source.query_store_readable());
        let (available, missing) = expected_capabilities(&source);
        assert!(!available.contains(&Capability::IntervalHistory));
        assert!(available.contains(&Capability::PlanCache));
        assert!(missing.iter().any(|missing| missing.capability == Capability::IntervalHistory));
    }
}
