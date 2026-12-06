//! Source-free estate triage over authenticated archive publications and derived diagnoses.
#[cfg(test)]
use culprit_protocol::PublishedResourceSelector;
pub use culprit_protocol::{
    DEFAULT_WAREHOUSE_FLEET_MAX_AGE_SECONDS, MAX_WAREHOUSE_FLEET_AGE_SECONDS, MAX_WAREHOUSE_FLEET_PAGE_ROWS,
    WarehouseCollectorTarget, WarehouseFleetCursor, WarehouseFleetFilter, WarehouseFleetFreshness, WarehouseFleetGap,
    WarehouseFleetReport, WarehouseFleetRequest, WarehouseFleetRow, WarehouseFleetRowTelemetry,
    WarehouseFleetSharedGroup, WarehouseFleetSort, WarehouseFleetSummary,
};

#[cfg(test)]
mod tests {
    use super::{
        DEFAULT_WAREHOUSE_FLEET_MAX_AGE_SECONDS, MAX_WAREHOUSE_FLEET_AGE_SECONDS, MAX_WAREHOUSE_FLEET_PAGE_ROWS,
        PublishedResourceSelector, WarehouseCollectorTarget, WarehouseFleetCursor, WarehouseFleetFilter,
        WarehouseFleetFreshness, WarehouseFleetGap, WarehouseFleetReport, WarehouseFleetRequest, WarehouseFleetRow,
        WarehouseFleetRowTelemetry, WarehouseFleetSharedGroup, WarehouseFleetSort, WarehouseFleetSummary,
    };
    use crate::{DatabaseIdentity, IncidentDatabaseSelector};

    #[test]
    fn fleet_request_validates_bounds_digests_and_filter_labels() {
        let mut request = WarehouseFleetRequest { as_of: "2026-04-01T12:00:00Z".into(), ..Default::default() };
        assert!(request.validate().is_ok());

        request.page_rows = 0;
        assert!(request.validate().is_err());
        request.page_rows = MAX_WAREHOUSE_FLEET_PAGE_ROWS + 1;
        assert!(request.validate().is_err());
        request.page_rows = MAX_WAREHOUSE_FLEET_PAGE_ROWS;

        request.max_age_seconds = 0;
        assert!(request.validate().is_err());
        request.max_age_seconds = DEFAULT_WAREHOUSE_FLEET_MAX_AGE_SECONDS;

        request.filter.environment = Some("prod\n".into());
        assert!(request.validate().is_err());
        request.filter.environment = Some("production".into());
        assert!(request.validate().is_ok());

        request.after = Some(WarehouseFleetCursor { selection_key: "bad".into(), resource_id: "b".repeat(64) });
        assert!(request.validate().is_err());
        request.after = Some(WarehouseFleetCursor { selection_key: "a".repeat(64), resource_id: "b".repeat(64) });
        assert!(request.validate().is_ok());
    }

    #[test]
    fn fleet_row_attention_tracks_incidents_high_findings_regressions_and_freshness() {
        let database = IncidentDatabaseSelector::from_route(&DatabaseIdentity::server(
            crate::engine_ids::MSSQL,
            "orders",
            "sql.example.internal",
            1433,
            Some("inc-1".to_string()),
        ))
        .unwrap();
        let mut row = WarehouseFleetRow {
            resource_id: "a".repeat(64),
            selector: PublishedResourceSelector { namespace_id: "b".repeat(64), database },
            engine: crate::engine_ids::MSSQL,
            database_name: "orders".into(),
            connection_alias: Some("orders-prod".into()),
            environment: Some("production".into()),
            shared_group: None,
            freshness: WarehouseFleetFreshness::Observed,
            latest_collected_from: "2026-04-01T11:55:00Z".into(),
            latest_collected_until: "2026-04-01T11:56:00Z".into(),
            latest_observed_from: Some("2026-04-01T11:50:00Z".into()),
            latest_observed_until: Some("2026-04-01T11:55:00Z".into()),
            active_incidents: 0,
            uncertain_incidents: 0,
            high_findings: 0,
            actionable_findings: 2,
            recent_regressions: 0,
            recent_changes: 1,
            input_read_complete: true,
            limitations: vec![],
            telemetry: None,
        };
        assert!(!row.needs_attention());
        row.high_findings = 1;
        assert!(row.needs_attention());
        row.high_findings = 0;
        row.freshness = WarehouseFleetFreshness::Stale;
        assert!(row.needs_attention());
    }
}
