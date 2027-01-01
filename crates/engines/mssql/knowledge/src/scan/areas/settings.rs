//! Settle the shared settings session and retain coverage for each declared family.
use crate::catalog::database_properties::{
    DATABASE_PROPERTIES_SOURCE, DatabasePropertiesObservation, DatabasePropertiesRead,
};
use crate::catalog::reads::settings::*;
use crate::catalog::settings::SettingRow;
use crate::probe::QueryStoreProbe;
use crate::row::invalid_data;
use crate::scan::areas::replication::{record_replica, record_state};
use crate::session::SqlServerSession;
use culprit_model::Result;
use culprit_model::catalog::{READ_ONLY_SETTING, Setting};
use culprit_protocol::CollectionStop;

pub struct CollectedSettings {
    pub settings: Vec<Setting>,
    pub database_properties: Option<Box<DatabasePropertiesRead>>,
}

pub async fn collect(
    sessions: &impl crate::scan::ScanSessions,
    target: culprit_protocol::CollectionTarget,
    azure_sql_database: bool,
    options: &QueryStoreProbe,
    coverage: &mut culprit_model::Coverage,
    grant: &str,
) -> CollectedSettings {
    let mut reader = sessions.open(culprit_protocol::CollectionBudget::default());
    collect_with(&mut reader, target, azure_sql_database, options, coverage, grant).await
}

pub async fn collect_with<R: SqlServerSession>(
    reader: &mut R,
    target: culprit_protocol::CollectionTarget,
    azure_sql_database: bool,
    options: &QueryStoreProbe,
    coverage: &mut culprit_model::Coverage,
    grant: &str,
) -> CollectedSettings {
    let started = std::time::SystemTime::now();
    let mut series = crate::session::ReadSeries::default();
    let mut pending = Vec::with_capacity(Kind::ALL.len());
    for kind in Kind::ALL {
        if kind == Kind::Server && azure_sql_database
            || kind == Kind::QueryStore && matches!(options, QueryStoreProbe::UnsupportedVersion)
        {
            pending.push((kind, None));
            continue;
        }
        let result = match (kind, options) {
            (Kind::QueryStore, QueryStoreProbe::Failed(error)) => Err(error.clone()),
            (Kind::QueryStore, QueryStoreProbe::Present(state)) => {
                query_store_options(&state.options).map(|values| FamilyRead { values, properties: None })
            }
            _ => {
                series
                    .read(async {
                        let read = read_family(reader, kind, MAX_SETTINGS_PER_SOURCE, None).await?;
                        if read.properties.as_ref().is_some_and(|point| {
                            target.database().is_none_or(|database| point.database != database.database)
                        }) {
                            return Err(CollectionStop::SourceChanged.error());
                        }
                        Ok(read)
                    })
                    .await
            }
        };
        pending.push((kind, Some(result)));
    }

    let settled = crate::session::finish(reader, Ok(())).await;
    let mut settings = Vec::new();
    let mut properties = Err(CollectionStop::InvalidPage.error());
    let (mut failed, mut of_replica) = (false, false);
    for (kind, result) in pending {
        let Some(result) = result else {
            coverage.not_applicable(kind.source(), culprit_model::message!("provider.mssql.settings.not_applicable"));
            continue;
        };
        // Query Store options came from a separately settled probe. Every other
        // family and its coverage must wait for this read session to settle.
        let result = if kind == Kind::QueryStore { result } else { settled.clone().and(result) };
        if kind == Kind::Database {
            properties =
                result.as_ref().map_err(Clone::clone).and_then(|read| read.properties.clone().ok_or_else(invalid_data));
            of_replica = properties.as_ref().is_ok_and(DatabasePropertiesObservation::is_readable_replica);
        }
        let result = result.map_err(|error| crate::sources::permission_hint(error, || grant));
        match coverage.read_rows(kind.source(), result.map(|read| read.values)) {
            Some(mut rows) => {
                if of_replica {
                    settle_for_replica(&mut rows);
                }
                settings.extend(rows.iter().filter_map(SettingRow::application));
            }
            None => failed = true,
        }
    }
    if let Err(error) = settled {
        coverage.source_failed(&crate::sources::SETTINGS, &error);
    } else if failed {
        coverage.partial(&crate::sources::SETTINGS, culprit_model::message!("provider.mssql.settings.partial"));
    } else {
        coverage.completed(&crate::sources::SETTINGS, settings.len());
    }
    if of_replica {
        record_replica(&mut settings);
    } else if properties.as_ref().is_ok_and(|point| point.catalog_read_only == Some(true)) {
        record_state(&mut settings, READ_ONLY_SETTING, "on");
    }
    let database_properties = retain_properties(target, properties, started, std::time::SystemTime::now(), coverage);
    CollectedSettings { settings, database_properties }
}

pub fn retain_properties(
    target: culprit_protocol::CollectionTarget,
    result: Result<DatabasePropertiesObservation>,
    started: std::time::SystemTime,
    finished: std::time::SystemTime,
    coverage: &mut culprit_model::Coverage,
) -> Option<Box<DatabasePropertiesRead>> {
    use culprit_model::StateSourceCoverage;
    use culprit_protocol::{NativeReadContext, ObservationReadContext, SourcePartition};
    let (source, observation, context) = match result {
        Ok(point) => {
            coverage.completed(&crate::sources::DATABASE_PROPERTIES, 1);
            let context = NativeReadContext {
                target: target.clone(),
                partition: SourcePartition::Target,
                observed_from: point.observed_from().to_owned(),
                observed_until: point.observed_at.clone(),
                database_writable: point.writable(),
            };
            (
                StateSourceCoverage::collected(DATABASE_PROPERTIES_SOURCE.into(), 1),
                Some(Box::new(point)),
                Ok(ObservationReadContext::Native { context: Box::new(context) }),
            )
        }
        Err(error) => {
            coverage.source_failed(&crate::sources::DATABASE_PROPERTIES, &error);
            (
                StateSourceCoverage::unavailable(
                    DATABASE_PROPERTIES_SOURCE.into(),
                    culprit_model::SourceFailure::of(&error, crate::rights::OPEN.named),
                    Some(CollectionStop::from_error(&error)),
                ),
                None,
                ObservationReadContext::collector(started, finished),
            )
        }
    };
    let result = context.and_then(|context| {
        let read = DatabasePropertiesRead { target, context, source, observation, read_complete: true };
        read.is_valid().then_some(Box::new(read)).ok_or_else(invalid_data)
    });
    match result {
        Ok(read) => Some(read),
        Err(error) => {
            coverage.source_failed(&crate::sources::DATABASE_PROPERTIES, &error);
            None
        }
    }
}
