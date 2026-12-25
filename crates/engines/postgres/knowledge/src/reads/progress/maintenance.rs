//! A bounded search of native per-backend views; no row proves neither absence nor completion.
use super::{analyze, cluster, index, vacuum};
use crate::family::rights::ALL_STATS;
use crate::maintenance_progress::PostgresMaintenanceProgressObservation;
use crate::reads::native;
use culprit_model::{ActivityKey, ErrorCode, Result, SourceFailure};
use culprit_protocol::text_query::{QueryRead, Row};

pub(super) use crate::request_work::acquisition::MAINTENANCE_SOURCE as SOURCE;

pub struct Read {
    pub source: &'static str,
    pub observation: Option<PostgresMaintenanceProgressObservation>,
    pub unavailable: Option<SourceFailure>,
}

#[derive(Clone, Copy)]
enum View {
    Index,
    Vacuum,
    Analyze,
    Cluster,
}

impl View {
    /// A command reports to one of them, so the search ends at the first row.
    fn answering(version: u32) -> impl Iterator<Item = Self> {
        [Self::Index, Self::Vacuum, Self::Analyze, Self::Cluster]
            .into_iter()
            .filter(move |view| version >= view.minimum_version())
    }

    fn minimum_version(self) -> u32 {
        match self {
            Self::Index | Self::Cluster => 120_000,
            Self::Vacuum => 90_600,
            Self::Analyze => 130_000,
        }
    }

    fn source(self) -> &'static str {
        match self {
            Self::Index => index::SOURCE,
            Self::Vacuum => vacuum::SOURCE,
            Self::Analyze => analyze::SOURCE,
            Self::Cluster => cluster::SOURCE,
        }
    }

    fn sql(
        self,
        database: &str,
        actor: &ActivityKey,
        version: u32,
    ) -> Result<crate::maintenance_progress::BoundProgressSql> {
        match self {
            Self::Index => index::sql(database, actor),
            Self::Vacuum => vacuum::sql(database, actor, version),
            Self::Analyze => analyze::sql(database, actor, version),
            Self::Cluster => cluster::sql(database, actor),
        }
    }

    fn decode(self, row: &Row, database: &str, actor: &ActivityKey) -> Result<PostgresMaintenanceProgressObservation> {
        match self {
            Self::Index => index::decode(row, database, actor),
            Self::Vacuum => vacuum::decode(row, database, actor),
            Self::Analyze => analyze::decode(row, database, actor),
            Self::Cluster => cluster::decode(row, database, actor),
        }
    }
}

pub(in crate::reads) fn statements(database: &str, actor: &ActivityKey, version: u32) -> Result<Vec<String>> {
    View::answering(version).map(|view| Ok(view.sql(database, actor, version)?.sql)).collect()
}

pub async fn read<R: QueryRead>(reader: &mut R, database_oid: &str, actor: &ActivityKey, version: u32) -> Result<Read> {
    let mut unavailable: Option<SourceFailure> = None;
    for view in View::answering(version) {
        let query = view.sql(database_oid, actor, version)?;
        match reader
            .query_array_rows(&query.sql, culprit_protocol::text_query::ArrayParameter::Text(query.params), 2)
            .await
        {
            Ok(rows) if rows.len() > 1 => return Err(native::invalid()),
            Ok(rows) => {
                if let Some(row) = rows.first() {
                    return Ok(Read {
                        source: view.source(),
                        observation: Some(view.decode(row, database_oid, actor)?),
                        unavailable: None,
                    });
                }
            }
            Err(error) if super::reader::optional(&error) => {
                if unavailable.as_ref().map(SourceFailure::code) != Some(ErrorCode::PermissionDenied) {
                    unavailable = Some(SourceFailure::of(&error, ALL_STATS));
                }
            }
            Err(error) => return Err(error),
        }
    }
    Ok(Read { source: SOURCE, observation: None, unavailable })
}
