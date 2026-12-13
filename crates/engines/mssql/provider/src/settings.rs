//! Settle the shared settings session and retain coverage for each declared family.
use crate::{
    probe::QueryStoreProbe,
    read::{NativeRead, invalid_data},
};
use culprit_model::{Result, catalog::Setting};
pub(crate) use culprit_mssql_knowledge::catalog::reads::settings::*;
use culprit_mssql_knowledge::catalog::{
    database_properties::{DATABASE_PROPERTIES_SOURCE, DatabasePropertiesObservation, DatabasePropertiesRead},
    settings::SettingRow,
};
use culprit_protocol::CollectionStop;

pub(crate) struct CollectedSettings {
    pub settings: Vec<Setting>,
    pub database_properties: Option<Box<DatabasePropertiesRead>>,
}

pub(crate) async fn collect(
    pool: std::sync::Arc<crate::conn::Pool>,
    target: culprit_protocol::CollectionTarget,
    azure_sql_database: bool,
    options: &QueryStoreProbe,
    coverage: &mut culprit_model::Coverage,
    grant: &str,
) -> CollectedSettings {
    let mut reader = crate::read::ReadSession::new(pool, culprit_protocol::CollectionBudget::default());
    collect_with(&mut reader, target, azure_sql_database, options, coverage, grant).await
}

async fn collect_with<R: NativeRead>(
    reader: &mut R,
    target: culprit_protocol::CollectionTarget,
    azure_sql_database: bool,
    options: &QueryStoreProbe,
    coverage: &mut culprit_model::Coverage,
    grant: &str,
) -> CollectedSettings {
    let started = std::time::SystemTime::now();
    let mut settings = Vec::new();
    let mut properties = Err(CollectionStop::InvalidPage.error());
    let mut failed = false;
    let mut stopped: Option<culprit_model::Error> = None;
    for kind in Kind::ALL {
        if kind == Kind::Server && azure_sql_database {
            coverage.not_applicable(kind.source(), culprit_model::message!("provider.mssql.settings.not_applicable"));
            continue;
        }
        let result = match (kind, options) {
            (Kind::QueryStore, QueryStoreProbe::UnsupportedVersion) => {
                coverage
                    .not_applicable(kind.source(), culprit_model::message!("provider.mssql.settings.not_applicable"));
                continue;
            }
            (Kind::QueryStore, QueryStoreProbe::Failed(error)) => Err(error.clone()),
            (Kind::QueryStore, QueryStoreProbe::Present(state)) => {
                query_store_options(&state.options).map(|values| FamilyRead { values, properties: None })
            }
            _ => match &stopped {
                Some(error) => Err(error.clone()),
                None => read_family(reader, kind, MAX_SETTINGS_PER_SOURCE, None).await,
            },
        };
        let result = result.and_then(|read| {
            if read
                .properties
                .as_ref()
                .is_some_and(|point| target.database().is_none_or(|database| point.database != database.database))
            {
                return Err(CollectionStop::SourceChanged.error());
            }
            Ok(read)
        });
        if kind == Kind::Database {
            properties =
                result.as_ref().map_err(Clone::clone).and_then(|read| read.properties.clone().ok_or_else(invalid_data));
        }
        let result = result.map_err(|error| {
            if stopped.is_none() && crate::read::stops_remaining_reads(&error) {
                stopped = Some(error.clone());
            }
            if error.code == culprit_model::ErrorCode::PermissionDenied {
                error.with_hint(grant.to_owned())
            } else {
                error
            }
        });
        match coverage.read_rows(kind.source(), result.map(|read| read.values)) {
            Some(rows) => settings.extend(rows.iter().filter_map(SettingRow::application)),
            None => failed = true,
        }
    }
    if reader.close().await == culprit_protocol::SourceShutdown::Unconfirmed {
        coverage.source_failed(&crate::sources::SETTINGS, &CollectionStop::CancellationUnconfirmed.error());
        properties = Err(CollectionStop::CancellationUnconfirmed.error());
    } else if failed {
        coverage.partial(&crate::sources::SETTINGS, culprit_model::message!("provider.mssql.settings.partial"));
    } else {
        coverage.completed(&crate::sources::SETTINGS, settings.len());
    }
    let database_properties = retain_properties(target, properties, started, std::time::SystemTime::now(), coverage);
    CollectedSettings { settings, database_properties }
}

fn retain_properties(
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
                    error.code,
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

#[cfg(test)]
pub(crate) mod tests;
