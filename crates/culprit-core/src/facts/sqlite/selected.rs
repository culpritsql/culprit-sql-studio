//! Bind selected file observations to the host's current record envelopes.
use crate::{
    Observation, ObservationBody,
    telemetry::{
        CollectionDescription, ObjectDefinitionFact, ObjectDefinitionRecord, SnapshotDataset, SourceObservation,
        TelemetryRecord,
    },
};
use culprit_model::{MeasurementScope, error::Result, error_detail::CollectionStop, native_counters::NativeCounterSet};
use culprit_protocol::MeaningKey;
use culprit_protocol::settings::{SettingDefaultSource, SettingNature, SettingObservation};
use culprit_sqlite_knowledge::{
    reads::{self, FileDataset},
    selected::{
        self, RetainedSetting, RetainedSettingNature, SETTINGS_CONTEXT, SETTINGS_NAMESPACE, SelectedRow,
        setting_is_measurement,
    },
};

pub fn snapshot_dataset(dataset: FileDataset) -> Option<SnapshotDataset> {
    Some(match dataset {
        FileDataset::Settings => SnapshotDataset::Settings,
        FileDataset::Operational => SnapshotDataset::Operational,
        FileDataset::Tables => SnapshotDataset::Tables,
        FileDataset::Indexes => SnapshotDataset::Indexes,
        FileDataset::Columns => SnapshotDataset::Columns,
        FileDataset::ForeignKeys => SnapshotDataset::ForeignKeys,
        FileDataset::Objects => SnapshotDataset::Objects,
        FileDataset::Triggers => SnapshotDataset::Triggers,
        FileDataset::Statistics => SnapshotDataset::Statistics,
        FileDataset::Sequences => SnapshotDataset::Sequences,
        FileDataset::Sizes | FileDataset::QueryLog | FileDataset::Integrity | FileDataset::WalFile => return None,
    })
}

pub fn bind_rows(rows: Vec<SelectedRow>) -> Result<Vec<TelemetryRecord>> {
    rows.into_iter().map(bind_row).collect()
}

fn bind_row(row: SelectedRow) -> Result<TelemetryRecord> {
    Ok(match row {
        SelectedRow::Setting(row) => TelemetryRecord::Setting(SettingObservation {
            source: reads::FILE_SOURCE.into(),
            namespace: SETTINGS_NAMESPACE.into(),
            name: row.pragma.name().into(),
            scope: MeasurementScope::Database,
            nature: if setting_is_measurement(row.pragma) {
                SettingNature::Measurement
            } else {
                SettingNature::Configuration
            },
            value: Some(row.raw),
            value_in_use: None,
            value_for_secondary: None,
            unit: None,
            native_context: Some(SETTINGS_CONTEXT.into()),
            native_source: None,
            pending_restart: None,
            native_is_default: None,
            default_value: None,
            default_source: SettingDefaultSource::Unknown,
        }),
        SelectedRow::Counters { source, counters } => TelemetryRecord::Operational(Observation::sample(
            source,
            counters.key()?,
            ObservationBody::CounterSet(counters),
        )),
        SelectedRow::CatalogCounters(point) => TelemetryRecord::Operational(Observation::sample(
            reads::SCHEMA_SOURCE,
            point.catalog.key()?,
            ObservationBody::CatalogCounters(point),
        )),
        SelectedRow::Catalog(catalog) => TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord::new(
            reads::SCHEMA_SOURCE.into(),
            ObjectDefinitionFact::NativeCatalog(catalog),
        )?),
    })
}

fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}

pub(crate) use culprit_sqlite_knowledge::reads::claims;

pub(crate) fn claims_operational(key: &MeaningKey) -> Result<bool> {
    let read = reads::selected_read(FileDataset::Operational).ok_or_else(invalid)?;
    if key.source.as_str() != read.source || key.dataset != SnapshotDataset::Operational.qualified_name()? {
        return Ok(false);
    }
    claims(key)
}

fn dataset(source: &CollectionDescription) -> Result<FileDataset> {
    let (wire, names) = match &source.observation {
        SourceObservation::PagedSnapshot { snapshot, header: None, scope: None } if snapshot.is_valid() => {
            (snapshot.dataset, snapshot.sources.iter().map(String::as_str).collect::<Vec<_>>())
        }
        SourceObservation::Snapshot { snapshot, header: None, scope: None } if snapshot.is_valid() => {
            (snapshot.dataset, snapshot.sources.iter().map(|source| source.source.as_str()).collect())
        }
        _ => return Err(invalid()),
    };
    let dataset = reads::RECIPES
        .iter()
        .map(|(dataset, _)| *dataset)
        .find(|dataset| snapshot_dataset(*dataset) == Some(wire))
        .ok_or_else(invalid)?;
    reads::validate_selected_scope(dataset, &source.target, &source.partition, &source.source, &names)?;
    Ok(dataset)
}

pub(crate) fn check_description(source: &CollectionDescription) -> Result<()> {
    dataset(source).map(drop)
}

pub(crate) fn project_setting(
    row: &SettingObservation,
    for_checks: bool,
) -> Result<Option<culprit_model::catalog::Setting>> {
    let nature = match row.nature {
        SettingNature::Configuration => RetainedSettingNature::Configuration,
        SettingNature::State => RetainedSettingNature::State,
        SettingNature::Measurement => RetainedSettingNature::Measurement,
        SettingNature::Unknown => RetainedSettingNature::Unknown,
    };
    selected::project_retained_setting(
        RetainedSetting {
            source: &row.source,
            namespace: &row.namespace,
            name: &row.name,
            scope: row.scope,
            nature,
            value: row.value.as_deref(),
            native_context: row.native_context.as_deref(),
            has_default: row.default_value.is_some(),
        },
        for_checks,
    )
}

pub(crate) fn check_record(source: &CollectionDescription, record: &TelemetryRecord) -> Result<()> {
    let dataset = dataset(source)?;
    let accepted = match record {
        TelemetryRecord::Setting(row) => dataset == FileDataset::Settings && project_setting(row, true).is_ok(),
        TelemetryRecord::ObjectDefinition(row) => {
            row.source == source.source
                && matches!(&row.fact, ObjectDefinitionFact::NativeCatalog(catalog)
                    if selected::accepts_catalog_kind(dataset, &catalog.object_type))
        }
        TelemetryRecord::Operational(row)
            if row.source.as_str() == source.source && row.scope == MeasurementScope::Database =>
        {
            match &row.body {
                ObservationBody::CatalogCounters(point) => selected::accepts_catalog_counters(
                    dataset,
                    &point.catalog.object_type,
                    point.counters.counters.len(),
                ),
                ObservationBody::CounterSet(point) => selected::accepts_counter_set(dataset, point),
                _ => false,
            }
        }
        _ => false,
    };
    accepted.then_some(()).ok_or_else(invalid)
}

/// Unwrap the admitted stream records. Native identity, values and wording all belong to SQLite Knowledge.
pub(crate) fn catalog_section(
    source: &CollectionDescription,
    records: &[&TelemetryRecord],
    read_complete: bool,
) -> Result<Option<culprit_model::GenericSection>> {
    use culprit_model::{SectionHeader, SectionProvenance, SectionReason, SectionSource, SectionStatus, SourceState};
    use culprit_sqlite_knowledge::catalog_section::{self, CatalogObject, CatalogRows};

    let dataset = dataset(source)?;
    let rows = match dataset {
        FileDataset::Objects | FileDataset::Triggers => {
            let objects = records
                .iter()
                .map(|record| {
                    let TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord {
                        fact: ObjectDefinitionFact::NativeCatalog(row),
                        ..
                    }) = record
                    else {
                        return Err(invalid());
                    };
                    CatalogObject::from_record(
                        dataset,
                        culprit_sqlite_knowledge::retained_catalog::RecordedRow {
                            identity: &row.identity,
                            kind: &row.object_type,
                            properties: &row.properties,
                        },
                    )
                })
                .collect::<Result<_>>()?;
            if dataset == FileDataset::Objects { CatalogRows::Objects(objects) } else { CatalogRows::Triggers(objects) }
        }
        FileDataset::Statistics => CatalogRows::Statistics(
            records
                .iter()
                .map(|record| catalog_section::statistics(catalog_counters(record)?))
                .collect::<Result<_>>()?,
        ),
        FileDataset::Sequences => CatalogRows::Sequences(
            records.iter().map(|record| catalog_section::sequence(catalog_counters(record)?)).collect::<Result<_>>()?,
        ),
        _ => return Ok(None),
    };
    let native = source.observation.snapshot().ok_or_else(invalid)?;
    let [coverage] = native.sources.as_slice() else { return Err(invalid()) };
    let outcome = culprit_model::coverage::read_outcome(coverage, records.len(), read_complete)?;
    let status = match outcome.state {
        SourceState::Collected => SectionStatus::Collected,
        SourceState::Empty => SectionStatus::Empty,
        SourceState::Partial => SectionStatus::Partial,
        SourceState::Unavailable => SectionStatus::Unavailable,
        SourceState::NotApplicable => SectionStatus::NotApplicable,
    };
    let observed_rows = matches!(status, SectionStatus::Collected | SectionStatus::Empty | SectionStatus::Partial)
        .then_some(records.len() as u32);
    let unavailable_reasons =
        outcome.reason.into_iter().map(|message| SectionReason { source: outcome.source.clone(), message }).collect();
    Ok(Some(rows.word(SectionHeader {
        id: String::new(),
        title: culprit_model::LocalizedText::raw(""),
        provenance: SectionProvenance {
            engine: source.target.engine(),
            scan_id: None,
            database: source.target.database().cloned(),
            taken_at: culprit_model::UtcInstant::parse(&native.observed_until)?,
        },
        status,
        sources: vec![SectionSource { source: outcome.source, state: Some(outcome.state) }],
        observed_rows,
        unavailable_reasons,
        limitations: vec![],
    })))
}

fn catalog_counters(record: &TelemetryRecord) -> Result<&NativeCounterSet> {
    let TelemetryRecord::Operational(Observation { body: ObservationBody::CounterSet(point), .. }) = record else {
        return Err(invalid());
    };
    Ok(point)
}

pub(crate) struct WalProjection;

impl crate::retained_synthesis::collected_evidence::native_operations::OperationalProjection for WalProjection {
    fn populate(
        &self,
        read: &crate::telemetry::CapturedOperationalRead,
        snapshot: &mut crate::SnapshotDraft,
        roster: &culprit_model::Roster,
    ) -> Result<()> {
        roster.require(&read.description.target.engine())?;
        check_description(&read.description)?;
        if snapshot.identity.as_ref() != read.description.target.database() {
            return Err(invalid());
        }
        let mut measurements = read.observations.iter().filter_map(wal_health);
        let health = measurements.next();
        if measurements.next().is_some() {
            return Err(invalid());
        }
        let mut coverage = culprit_model::coverage::Coverage::default();
        if health.is_some() {
            coverage.completed(&reads::WAL_SOURCE, 1);
        }
        crate::coverage::CoverageExt::append_to(coverage, snapshot);
        super::set_file_health(snapshot, health);
        Ok(())
    }

    fn includes(&self, record: &TelemetryRecord, finding: &crate::Finding) -> bool {
        culprit_sqlite_knowledge::checks::supports_wal_finding(&finding.check)
            && record.operational().and_then(wal_health).is_some()
    }

    fn representative(
        &self,
        _original: &dyn culprit_evidence::original_projection::OriginalProjection<crate::evidence::NativeProjection>,
        _finding: &crate::Finding,
    ) -> Result<Option<culprit_protocol::derived_diagnosis::DerivedQuery>> {
        Ok(None)
    }
}

fn wal_health(observation: &Observation) -> Option<super::SqliteFileHealth> {
    let ObservationBody::CounterSet(point) = &observation.body else { return None };
    selected::retained_wal(point)
}

#[cfg(test)]
mod tests {
    use super::{SETTINGS_CONTEXT, SETTINGS_NAMESPACE, project_setting, reads};
    use culprit_model::{MeasurementScope, error_detail::CollectionStop};
    use culprit_protocol::settings::{SettingDefaultSource, SettingNature, SettingObservation};

    fn setting_row(name: &str, value: &str, nature: SettingNature) -> SettingObservation {
        SettingObservation {
            source: reads::FILE_SOURCE.into(),
            namespace: SETTINGS_NAMESPACE.into(),
            name: name.into(),
            scope: MeasurementScope::Database,
            nature,
            value: Some(value.into()),
            value_in_use: None,
            value_for_secondary: None,
            unit: None,
            native_context: Some(SETTINGS_CONTEXT.into()),
            native_source: None,
            pending_restart: None,
            native_is_default: None,
            default_value: None,
            default_source: SettingDefaultSource::Unknown,
        }
    }

    #[test]
    fn retained_file_settings_reject_values_and_provenance_the_file_never_supplied() {
        let baseline = setting_row("journal_mode", "wal", SettingNature::Configuration);
        for case in ["effective", "secondary", "unit", "origin", "restart", "default"] {
            let mut changed = baseline.clone();
            match case {
                "effective" => changed.value_in_use = Some("delete".into()),
                "secondary" => changed.value_for_secondary = Some("delete".into()),
                "unit" => changed.unit = Some("ms".into()),
                "origin" => changed.native_source = Some("configuration".into()),
                "restart" => changed.pending_restart = Some(false),
                _ => changed.native_is_default = Some(false),
            }
            assert!(changed.is_valid(), "{case}");
            for for_checks in [true, false] {
                let error = project_setting(&changed, for_checks).unwrap_err();
                assert_eq!(CollectionStop::from_error(&error), CollectionStop::InvalidPage, "{case}");
            }
        }
    }

    #[test]
    fn project_setting_rejects_state_and_unknown_natures_for_configuration_and_measurement_pragmas() {
        for for_checks in [true, false] {
            let projected =
                project_setting(&setting_row("journal_mode", "wal", SettingNature::Configuration), for_checks)
                    .unwrap()
                    .unwrap();
            assert_eq!(projected.name, "journal_mode");
            assert_eq!(projected.value, "wal");
            assert_eq!(projected.scope, "database");

            for nature in [SettingNature::State, SettingNature::Unknown, SettingNature::Measurement] {
                let error = project_setting(&setting_row("journal_mode", "wal", nature), for_checks).unwrap_err();
                assert_eq!(
                    CollectionStop::from_error(&error),
                    CollectionStop::InvalidPage,
                    "journal_mode {nature:?} for_checks={for_checks}"
                );
            }

            for nature in [SettingNature::Configuration, SettingNature::State, SettingNature::Unknown] {
                let error = project_setting(&setting_row("page_count", "128", nature), for_checks).unwrap_err();
                assert_eq!(
                    CollectionStop::from_error(&error),
                    CollectionStop::InvalidPage,
                    "page_count {nature:?} for_checks={for_checks}"
                );
            }
        }

        assert!(
            project_setting(&setting_row("page_count", "128", SettingNature::Measurement), true).unwrap().is_none()
        );
        let error = project_setting(&setting_row("page_count", "128", SettingNature::Measurement), false).unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::InvalidPage);
    }
}
