//! Check the saved reads of a file and put them back into a report.
use crate::{
    Observation, ObservationBody,
    retained_synthesis::collected_evidence::{
        catalogs::project_sqlite_catalog,
        native_operations::{CaptureRegistration, ReadProjection},
    },
    telemetry::{
        CollectionDescription, ObjectDefinitionFact, ObjectDefinitionRecord, SourceObservation, TelemetryRecord,
    },
};
use culprit_model::{error::Result, error_detail::CollectionStop};
use culprit_sqlite_knowledge::{
    reads::{self, Read},
    selected::{self, RetainedSqliteRecord},
};

pub(crate) const REGISTRATION: CaptureRegistration = CaptureRegistration {
    claims: reads::claims,
    meaning: ReadProjection::Catalog {
        project: project_sqlite_catalog,
        section: catalog_section,
        setting: selected::project_retained_setting,
    },
    check_description,
    check_record,
    plain_records: true,
};

fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}

fn selection(source: &CollectionDescription) -> Result<&'static Read> {
    let (wire, names) = match &source.observation {
        SourceObservation::PagedSnapshot { snapshot, header: None, scope: None } if snapshot.is_valid() => {
            (snapshot.dataset, snapshot.sources.iter().map(String::as_str).collect::<Vec<_>>())
        }
        SourceObservation::Snapshot { snapshot, header: None, scope: None } if snapshot.is_valid() => {
            (snapshot.dataset, snapshot.sources.iter().map(|source| source.source.as_str()).collect())
        }
        _ => return Err(invalid()),
    };
    let read = Read::from_snapshot(&wire).ok_or_else(invalid)?;
    read.validate_scope(&source.target, &source.partition, &source.source, &names)?;
    Ok(read)
}

pub(crate) fn check_description(source: &CollectionDescription) -> Result<()> {
    selection(source).map(drop)
}

pub(crate) fn check_record(source: &CollectionDescription, record: &TelemetryRecord) -> Result<()> {
    let dataset = selection(source)?.dataset;
    let input = match record {
        TelemetryRecord::Setting(row) => RetainedSqliteRecord::Setting(row),
        TelemetryRecord::ObjectDefinition(row) => RetainedSqliteRecord::ObjectDefinition {
            source: &row.source,
            object_type: match &row.fact {
                ObjectDefinitionFact::NativeCatalog(catalog) => Some(&catalog.object_type),
                _ => None,
            },
        },
        TelemetryRecord::Operational(row) => match &row.body {
            ObservationBody::CatalogCounters(point) => RetainedSqliteRecord::CatalogCounters {
                source: row.source.as_str(),
                scope: row.scope,
                object_type: &point.catalog.object_type,
                counter_count: point.counters.counters.len(),
            },
            ObservationBody::CounterSet(point) => {
                RetainedSqliteRecord::CounterSet { source: row.source.as_str(), scope: row.scope, counters: point }
            }
            _ => RetainedSqliteRecord::Other,
        },
        _ => RetainedSqliteRecord::Other,
    };
    selected::validate_retained_record(dataset, &source.source, input)
}

/// Unwrap the admitted stream records. Native identity, values and wording all belong to SQLite Knowledge.
pub(crate) fn catalog_section(
    source: &CollectionDescription,
    records: &[&TelemetryRecord],
    read_complete: bool,
) -> Result<Option<culprit_model::GenericSection>> {
    use culprit_sqlite_knowledge::catalog_section::CatalogRecord;

    let read = selection(source)?;
    let records = records.iter().map(|record| match record {
        TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord {
            fact: ObjectDefinitionFact::NativeCatalog(row),
            ..
        }) => Some(CatalogRecord::Object(row.as_ref().into())),
        TelemetryRecord::Operational(Observation { body: ObservationBody::CounterSet(point), .. }) => {
            Some(CatalogRecord::Measurements(point))
        }
        _ => None,
    });
    let database = source.target.database().ok_or_else(invalid)?;
    read.catalog_section(database, source.observation.snapshot(), records, read_complete)
}
