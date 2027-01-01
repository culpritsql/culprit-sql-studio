//! An interactive process-list point has a session default database, never a native request generation.
use super::*;
use crate::activity::{ProgressSessionPoint as Point, decode_progress_session, progress_session_query};
use crate::reads::session::Value;
use culprit_model::message;

pub(super) struct Capture {
    point: Option<Point>,
}

pub(super) async fn read<R: QueryRead>(
    reader: &mut R,
    session: u64,
    context: &Context,
    sql_bytes: usize,
) -> Result<Capture> {
    let names = context.connection.names();
    let sql = progress_session_query(names.flavor);
    let mut rows =
        match reader.read(&sql, vec![Value::UInt(sql_bytes as u64), session.into(), names.listed()?.into()], 2).await {
            Ok(rows) => rows,
            Err(error) if source_native::local_context::unavailable(&error) => return Ok(Capture { point: None }),
            Err(error) => return Err(error),
        };
    names.as_in_the_catalog(&mut rows, &["db"])?;
    let point = match rows.as_slice() {
        [] => None,
        [row] => decode_progress_session(
            row,
            session,
            context.connection.connection_id,
            &context.connection.database_name,
            sql_bytes,
            crate::reads::session::TAG,
        )?,
        _ => return Err(source_native::invalid()),
    };
    Ok(Capture { point })
}

impl Capture {
    pub(super) fn validate(&self, context: &NativeReadContext) -> Result<()> {
        if self.point.as_ref().is_some_and(|point| !point.context(context.clone()).is_valid()) {
            return Err(source_native::invalid());
        }
        Ok(())
    }

    pub(super) fn project(self, session: &str, context: NativeReadContext) -> MysqlProgress {
        let mut progress = MysqlProgress::unobserved(session, context.observed_until.clone());
        progress.running = None;
        let Some(point) = self.point else {
            progress.note = Some(message!("provider.mysql.progress.unavailable").into());
            return progress;
        };
        progress.note = Some(message!("provider.mysql.progress.independent_session").into());
        let session_context = point.context(context);
        progress.running = match point.command.as_str() {
            "Sleep" => Some(false),
            "Query" | "Execute" => Some(true),
            _ => None,
        };
        progress.taken_at = point.at.clone();
        progress.statement = point.sql;
        progress.state = point.state.clone().or(Some(point.command));
        if let Some((index, total, percent)) = point.stage {
            progress.phase = Some(super::live::mariadb_phase(point.state.as_deref(), index, total));
            progress.phase_fraction = percent;
        }
        progress.session_context = Some(Box::new(session_context));
        progress
    }
}

#[cfg(test)]
mod tests;
