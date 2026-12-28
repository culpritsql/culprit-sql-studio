use super::*;
use culprit_core::evidence::EvidenceCapture;
use culprit_core::evidence::NativeProjection;
use culprit_model::Counter;
use culprit_model::{
    MeasurementScope,
    catalog::{CatalogExpression, MAX_CATALOG_EXPRESSION_BYTES},
    coverage::StateSourceCoverage,
    derived_diagnosis::DerivedDisplayContext,
    plan::{DefinitionPayload, PayloadUnavailable},
    time::ResetMarker,
};
use culprit_mssql::catalog::{
    columns::MssqlColumnDefinition, statistics::MssqlStatisticsSnapshot, tables::MssqlTableSnapshot,
};
use culprit_mssql_portable::reports::catalog::MssqlIndexUsage;
use culprit_protocol::SourcePartition;
use culprit_protocol::settings::{SettingDefaultSource, SettingNature, SettingObservation};

pub(super) fn policy() -> ChecksSynthesizer {
    ChecksSynthesizer::new_in(
        Arc::new(culprit_core::analysis::Pipeline::builtin()),
        "retained-catalog-policy-1",
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap()
}
pub(super) fn display() -> DerivedDisplayContext {
    DerivedDisplayContext {
        connection_alias: "Controlled catalog alias".into(),
        environment: None,
        database_name: None,
    }
}
pub(super) async fn query() -> EvidenceCapture {
    let original = crate::capture_fixtures::query_compilation_followup::query_compilation_followup_original();
    let fixture = Fixture::with_collector_bounds_and_sequence(
        original.source,
        original.records,
        1,
        "2020-01-01T12:01:00Z",
        "2020-01-01T12:01:01Z",
    )
    .await
    .unwrap();
    fixture.read().await
}
pub(super) async fn capture(
    source: CollectionDescription,
    records: Vec<TelemetryRecord>,
    sequence: u64,
    at: &str,
    family: EvidenceFamily,
) -> EvidenceCapture {
    let until = (culprit_model::parse_utc_instant(at).unwrap() + chrono::Duration::seconds(1)).to_rfc3339();
    let fixture = Fixture::with_collector_bounds_and_sequence(source, records, sequence, at, &until).await.unwrap();
    fixture.read_families_with_recovery(&[family], RecoveryPayloadBudget::default()).await
}
pub(super) fn set_native_clock(source: &mut CollectionDescription, at: &str) {
    let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } = &mut source.observation else {
        panic!()
    };
    header.observed_from = at.into();
    header.observed_until = (culprit_model::parse_utc_instant(at).unwrap() + chrono::Duration::seconds(1)).to_rfc3339();
}
pub(super) fn source(
    primary: &NativeProjection<'_>,
    dataset: SnapshotDataset,
    name: &str,
    at: &str,
    rows: usize,
    partial: bool,
) -> CollectionDescription {
    let mut source = primary.source().clone();
    source.source = "controlled-retained-catalog".into();
    source.partition = SourcePartition::Target;
    source.observation = SourceObservation::plain_snapshot(StateSnapshotDescription {
        dataset,
        observed_from: at.into(),
        observed_until: at.into(),
        records: rows as u32,
        sources: vec![StateSourceCoverage::observed(name.into(), rows as u32, !partial)],
    });
    set_native_clock(&mut source, at);
    source
}
pub(super) fn native_table() -> MssqlTableSnapshot {
    let (_, rows) = crate::capture_fixtures::table_full_text::table_full_text_evidence(
        crate::capture_fixtures::table_full_text::TableFullTextCase::Enabled,
    );
    let TelemetryRecord::Operational(culprit_core::Observation {
        body:
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::MssqlFact::MssqlTable(table),
            )),
        ..
    }) = rows.into_iter().next().unwrap()
    else {
        panic!()
    };
    *table
}
pub(super) fn table_rows(
    primary: &NativeProjection<'_>,
    at: &str,
    partial: bool,
) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let table = native_table();
    let records = vec![TelemetryRecord::Operational(culprit_core::Observation::sample(
        culprit_model::coverage::sources::TABLES,
        table.identity.key().unwrap(),
        culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
            crate::capture_fixtures::MssqlFact::MssqlTable(Box::new(table)),
        )),
    ))];
    (
        source(primary, SnapshotDataset::Tables, culprit_model::coverage::sources::TABLES, at, records.len(), partial),
        records,
    )
}
pub(super) async fn table(primary: &NativeProjection<'_>, at: &str, sequence: u64, partial: bool) -> EvidenceCapture {
    let (source, rows) = table_rows(primary, at, partial);
    capture(source, rows, sequence, at, EvidenceFamily::OperationalSamples).await
}
pub(super) async fn index(
    primary: &NativeProjection<'_>,
    at: &str,
    sequence: u64,
    other_literal: bool,
    unavailable: bool,
) -> EvidenceCapture {
    let (source, rows) = index_rows(primary, at, other_literal, unavailable);
    capture(source, rows, sequence, at, EvidenceFamily::OperationalSamples).await
}
pub(super) fn index_rows(
    primary: &NativeProjection<'_>,
    at: &str,
    other_literal: bool,
    unavailable: bool,
) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (_, mut rows) = crate::capture_fixtures::index_configuration::index_configuration_evidence(
        crate::capture_fixtures::index_configuration::IndexConfigurationCase::Mixed,
    );
    let table = native_table();
    let TelemetryRecord::Operational(row) = &mut rows[0] else { panic!() };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
        crate::capture_fixtures::MssqlFact::MssqlIndex(index),
    )) = &mut row.body
    else {
        panic!()
    };
    index.parent_object = table.identity;
    index.parent_schema = table.schema;
    index.parent_name = table.name;
    index.parent_modified_without_offset = table.modified_without_offset;
    index.configuration = None;
    index.usage = MssqlIndexUsage::NotCollected;
    index.columns.truncate(1);
    index.columns[0].column_id = 1;
    index.columns[0].name = "status".into();
    index.filter = Some(if unavailable {
        CatalogExpression {
            native_sha256: None,
            payload: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        }
    } else {
        CatalogExpression::sql_for_grammar(
            if other_literal { "[status] = N'other-catalog-canary'" } else { "[status] = N'private-catalog-canary'" },
            crate::fixture_admission::fixture_engine(culprit_portable_roster::engine_ids::MSSQL).grammar(),
            MAX_CATALOG_EXPRESSION_BYTES,
        )
    });
    row.key = index.key().unwrap();
    assert!(row.is_valid());
    let source =
        source(primary, SnapshotDataset::Indexes, culprit_model::coverage::sources::INDEXES, at, rows.len(), false);
    (source, rows)
}
pub(super) fn column_rows(primary: &NativeProjection<'_>, at: &str) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let table = native_table();
    let column = MssqlColumnDefinition {
        table: table.identity,
        schema: table.schema,
        table_name: table.name,
        table_modified_without_offset: table.modified_without_offset,
        column_id: 1,
        name: "status".into(),
        user_type_id: 56,
        system_type_id: 56,
        type_schema: "sys".into(),
        type_name: "int".into(),
        max_length: 4,
        precision: 10,
        scale: 0,
        nullable: false,
        identity: false,
        computed: None,
        default: None,
        collation: None,
    };
    let rows = vec![TelemetryRecord::ObjectDefinition(
        ObjectDefinitionRecord::new(
            culprit_model::coverage::sources::COLUMNS.into(),
            ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::MssqlFact::MssqlColumn(Box::new(column)),
            )),
        )
        .unwrap(),
    )];
    let source =
        source(primary, SnapshotDataset::Columns, culprit_model::coverage::sources::COLUMNS, at, rows.len(), false);
    (source, rows)
}
pub(super) async fn columns(primary: &NativeProjection<'_>, at: &str, sequence: u64) -> EvidenceCapture {
    let (source, rows) = column_rows(primary, at);
    capture(source, rows, sequence, at, EvidenceFamily::ObjectDefinitions).await
}
pub(super) fn statistics_rows(
    primary: &NativeProjection<'_>,
    at: &str,
) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let table = native_table();
    let statistic = MssqlStatisticsSnapshot {
        table: table.identity,
        schema: table.schema,
        table_name: table.name,
        statistics_id: 1,
        name: "native_statistics".into(),
        auto_created: true,
        user_created: false,
        no_recompute: false,
        memory_optimized: false,
        properties_available: true,
        last_updated_without_offset: Some("2020-01-01T09:00:00.003".into()),
        rows: Some(Counter::new(10)),
        rows_sampled: Some(Counter::new(10)),
        histogram_steps: Some(2),
        unfiltered_rows: Some(Counter::new(10)),
        modifications: Some(Counter::new(0)),
        modifications_reset: ResetMarker::Unknown,
    };
    let rows = vec![TelemetryRecord::Operational(culprit_core::Observation::sample(
        culprit_model::coverage::sources::STATISTICS,
        statistic.key().unwrap(),
        culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
            crate::capture_fixtures::MssqlFact::MssqlStatistics(Box::new(statistic)),
        )),
    ))];
    let source = source(
        primary,
        SnapshotDataset::Statistics,
        culprit_model::coverage::sources::STATISTICS,
        at,
        rows.len(),
        false,
    );
    (source, rows)
}
pub(super) async fn statistics(primary: &NativeProjection<'_>, at: &str, sequence: u64) -> EvidenceCapture {
    let (source, rows) = statistics_rows(primary, at);
    let collected_at = (culprit_model::parse_utc_instant(at).unwrap() + chrono::Duration::seconds(5)).to_rfc3339();
    capture(source, rows, sequence, &collected_at, EvidenceFamily::OperationalSamples).await
}
pub(super) fn settings_rows(
    primary: &NativeProjection<'_>,
    at: &str,
    value: Option<&str>,
    partial: bool,
) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let rows = vec![TelemetryRecord::Setting(SettingObservation {
        source: culprit_mssql::read_sources::catalog::SCOPED_SETTINGS.id.into(),
        namespace: "sys.database_scoped_configurations".into(),
        name: "MAXDOP".into(),
        scope: MeasurementScope::Database,
        nature: SettingNature::Configuration,
        value: value.map(str::to_owned),
        value_in_use: None,
        value_for_secondary: None,
        unit: None,
        native_context: None,
        native_source: None,
        pending_restart: None,
        native_is_default: None,
        default_value: None,
        default_source: SettingDefaultSource::Unknown,
    })];
    (
        source(
            primary,
            SnapshotDataset::Settings,
            culprit_mssql::read_sources::catalog::SCOPED_SETTINGS.id,
            at,
            rows.len(),
            partial,
        ),
        rows,
    )
}
pub(super) async fn settings(
    primary: &NativeProjection<'_>,
    at: &str,
    sequence: u64,
    value: Option<&str>,
    partial: bool,
) -> EvidenceCapture {
    let (source, rows) = settings_rows(primary, at, value, partial);
    capture(source, rows, sequence, at, EvidenceFamily::SettingObservations).await
}
