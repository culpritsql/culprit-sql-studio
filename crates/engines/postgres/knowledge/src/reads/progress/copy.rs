//! The selected COPY view is read once on the same actor/context owner as Live and retained work.
use super::reader;
use crate::reads::native;
use crate::{
    family::{activity_point::BackendPoint, rights::ALL_STATS},
    maintenance_progress::{decode_selected_actor, selected_sql},
    request_work::{PostgresCopyProgress, copy::PostgresCopyWorkObservation},
};
use culprit_model::{
    ActivityScopeBasis, ErrorCode, GrammarProfile, Result, SourceFailure, plan::DefinitionPayload, time::canonical_time,
};
use culprit_protocol::CollectionStop;
use culprit_protocol::text_query::{QueryRead, Row};

use crate::request_work::copy::COPY_COLUMNS;
pub(super) use crate::request_work::copy::{COPY_MINIMUM_VERSION, COPY_SOURCE};

pub struct Read {
    pub observation: Option<PostgresCopyWorkObservation>,
    pub unavailable: Option<SourceFailure>,
}

pub async fn read<R: QueryRead>(
    reader: &mut R,
    database_oid: &str,
    database: &str,
    actor: &BackendPoint,
    version: u32,
    sql: Option<&str>,
    grammar: &GrammarProfile,
) -> Result<Read> {
    if version < COPY_MINIMUM_VERSION {
        return Ok(Read { observation: None, unavailable: Some(ErrorCode::Unsupported.into()) });
    }
    let query = selected_sql(COPY_SOURCE, COPY_COLUMNS, database_oid, &actor.key)?;
    match reader.query_array_rows(&query.sql, culprit_protocol::text_query::ArrayParameter::Text(query.params), 2).await
    {
        Ok(rows) if rows.len() > 1 => Err(native::invalid()),
        Ok(rows) => Ok(Read {
            observation: rows
                .first()
                .map(|row| decode(row, database_oid, database, actor, sql, grammar))
                .transpose()?,
            unavailable: None,
        }),
        Err(error) if reader::optional(&error) => {
            Ok(Read { observation: None, unavailable: Some(SourceFailure::of(&error, ALL_STATS)) })
        }
        Err(error) => Err(error),
    }
}

fn decode(
    row: &Row,
    database_oid: &str,
    database: &str,
    actor: &BackendPoint,
    sql: Option<&str>,
    grammar: &GrammarProfile,
) -> Result<PostgresCopyWorkObservation> {
    let key = decode_selected_actor(row, database_oid, &actor.key)?;
    if actor.database.as_deref() != Some(database) || actor.scope != ActivityScopeBasis::SessionDatabase {
        return Err(CollectionStop::SourceChanged.error());
    }
    let statement_identity = actor.statement_identity.clone().ok_or_else(native::invalid)?;
    let point = PostgresCopyWorkObservation {
        observed_at: canonical_time(&native::text(row, "observed_at")?)?,
        actor: key,
        database: database.into(),
        scope: actor.scope,
        statement_identity,
        statement: sql
            .map(|sql| DefinitionPayload::sql_with_grammar(sql, grammar))
            .unwrap_or_else(|| actor.statement.clone()),
        progress: Box::new(PostgresCopyProgress::decode(row)?),
    };
    if !point.is_valid() {
        return Err(native::invalid());
    }
    Ok(point)
}
