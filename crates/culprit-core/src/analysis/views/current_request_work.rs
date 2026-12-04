//! Native event counters describe the selected request's work, without deriving spill cost or resource limits.
use crate::facts::{ClickhouseFact, EngineFact, MssqlFact, MysqlFact, PostgresFact};
use crate::{CurrentRequestWorkEntry, CurrentRequestWorkReport, telemetry::*};
use culprit_check_kit::request_work::RequestWorkDetails;
use culprit_clickhouse_knowledge::health;
use culprit_model::{Error, Metric, Result, locate_error, t};
use culprit_mssql::request_work::{self as mssql, PlanReading, RequestWorkReader};
use culprit_mysql_knowledge::request_work as mysql;
use culprit_postgres_knowledge::request_work as postgres;

pub fn explain(snapshot: &CurrentRequestWorkSnapshot, read_complete: bool) -> Result<CurrentRequestWorkReport> {
    if !snapshot.is_valid_read(read_complete) {
        return Err(locate_error!(Error::invalid(t!("view.current_request_work.invalid"))));
    }
    let entries: Vec<CurrentRequestWorkEntry> = snapshot.observations.iter().map(entry).collect::<Result<_>>()?;
    let mut limitations = vec![t!("view.current_request_work.limit.point")];
    if snapshot.profile == CurrentRequestWorkProfile::MysqlStatementEvent {
        limitations.extend(mysql::limitations());
    }
    limitations.push(t!("view.current_request_work.limit.disappearance"));
    match snapshot.profile {
        CurrentRequestWorkProfile::MssqlRequest => limitations.extend(mssql::limitations()),
        CurrentRequestWorkProfile::PostgresCopy => limitations.extend(postgres::limitations()),
        _ => {}
    }
    if !snapshot.context.has_qualified_local_owner() {
        limitations.push(t!("view.current_request_work.limit.current_scope"));
    }
    if !read_complete || snapshot.observations.len() != snapshot.coverage.records as usize {
        limitations.push(t!("view.current_request_work.limit.read"));
    }
    if !snapshot.coverage.complete_scope {
        limitations.push(t!("view.current_request_work.limit.sampled"));
    }
    let statement_events = || {
        snapshot.observations.iter().filter_map(|row| match &row.body {
            crate::ObservationBody::Engine(EngineFact::Mysql(MysqlFact::CurrentRequestWork(row))) => Some(row.as_ref()),
            _ => None,
        })
    };
    mysql::limitations_before_statement(
        statement_events().map(|row| (row.scope == ActivityScopeBasis::SessionDatabase, row.work.as_ref())),
        &mut limitations,
    );
    if entries.iter().any(|row| matches!(row.statement, DefinitionPayload::Unavailable { .. })) {
        limitations.push(t!("view.current_request_work.limit.statement"));
    }
    mysql::limitations_after_statement(statement_events().map(|row| row.work.as_ref()), &mut limitations);
    Ok(CurrentRequestWorkReport {
        source: snapshot.source.clone(),
        context: snapshot.context.clone(),
        source_state: snapshot.coverage.state,
        source_reason: None,
        read_complete,
        native_rows: snapshot.coverage.records,
        observed_rows: snapshot.observations.len() as u32,
        binding: snapshot.result.binding,
        membership: snapshot.result.membership,
        title: t!("view.current_request_work.title"),
        summary: summary(snapshot),
        limitations,
        entries,
    })
}

fn summary(snapshot: &CurrentRequestWorkSnapshot) -> String {
    match snapshot.result.binding {
        FocusedRequestBinding::ParticipantMissing => t!("view.current_request_work.summary.missing"),
        FocusedRequestBinding::ParticipantChanged => t!("view.current_request_work.summary.changed"),
        _ => match snapshot.result.membership {
            FocusedRequestMembership::Unavailable => t!("view.current_request_work.summary.unavailable"),
            FocusedRequestMembership::NotObserved => match snapshot.profile {
                CurrentRequestWorkProfile::ClickHouseProcess => health::absent_request_work(),
                CurrentRequestWorkProfile::PostgresCopy => postgres::not_observed(),
                CurrentRequestWorkProfile::MssqlRequest => mssql::not_observed(),
                _ => t!("view.current_request_work.summary.not_observed"),
            },
            FocusedRequestMembership::Observed if snapshot.observations.is_empty() => {
                t!("view.current_request_work.summary.read_gap")
            }
            FocusedRequestMembership::Observed => match snapshot.result.binding {
                FocusedRequestBinding::Matched => t!("view.current_request_work.summary.matched"),
                FocusedRequestBinding::UnverifiedOriginalScope => t!("view.current_request_work.summary.unverified"),
                _ => t!("view.current_request_work.summary.independent"),
            },
        },
    }
}

fn entry(row: &crate::Observation) -> Result<CurrentRequestWorkEntry> {
    if !row.is_valid() {
        return Err(locate_error!(Error::invalid(t!("view.current_request_work.invalid"))));
    }
    let crate::ObservationBody::Engine(fact) = &row.body else {
        return Err(locate_error!(Error::invalid(t!("view.current_request_work.invalid"))));
    };
    // Decode the admitted union once. Each native owner words only its own validated payload.
    match fact {
        EngineFact::Clickhouse(ClickhouseFact::CurrentRequestWork(row)) => {
            let declared = row.declared()?;
            let words = health::word_request_work(&declared);
            Ok(build_entry(
                declared.key()?,
                declared.observed_at,
                declared.actor,
                declared.database,
                row.scope,
                declared.statement_identity,
                declared.statement,
                words.title,
                RequestWorkDetails {
                    explanation: words.explanation,
                    metrics: words.metrics.into_iter().map(|(key, text)| Metric::said_text(key, text)).collect(),
                    investigation: words.investigation,
                    verify: words.verify,
                },
            ))
        }
        EngineFact::Mysql(MysqlFact::CurrentRequestWork(row)) => Ok(build_entry(
            row.key()?,
            row.observed_at.clone(),
            row.actor.clone(),
            row.database.clone(),
            row.scope,
            row.statement_identity.clone(),
            row.statement.clone(),
            None,
            mysql::details(&row.work),
        )),
        EngineFact::Postgres(PostgresFact::CurrentRequestWork(row)) => Ok(build_entry(
            row.key()?,
            row.observed_at.clone(),
            row.actor.clone(),
            row.database.clone(),
            row.scope,
            row.statement_identity.clone(),
            row.statement.clone(),
            None,
            postgres::details(&row.progress),
        )),
        EngineFact::Mssql(MssqlFact::CurrentRequestWork(row)) => {
            let work = &row.work;
            let plan = match &work.current_plan {
                MssqlCurrentRequestPlan::Observed { observed_from, observed_until, context, plan } => {
                    PlanReading::Observed {
                        from: observed_from,
                        until: observed_until,
                        generation: &context.identity.plan_generation,
                        compiled: &context.identity.created_without_offset,
                        available: plan.is_available(),
                    }
                }
                MssqlCurrentRequestPlan::Unavailable { reason } => PlanReading::Unavailable { reason: *reason },
            };
            let details = mssql::details(RequestWorkReader {
                elapsed_ms: work.elapsed_ms,
                cpu_ms: work.cpu_ms,
                reads: &work.reads,
                writes: &work.writes,
                logical_reads: &work.logical_reads,
                rows_returned: &work.rows_returned,
                plan,
            });
            Ok(build_entry(
                row.key()?,
                row.observed_at.clone(),
                row.actor.clone(),
                row.database.clone(),
                row.scope,
                row.statement_identity.clone(),
                row.statement.clone(),
                None,
                details,
            ))
        }
        _ => Err(locate_error!(Error::invalid(t!("view.current_request_work.invalid")))),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_entry(
    observation_key: String,
    observed_at: String,
    actor: ActivityKey,
    database: String,
    scope: ActivityScopeBasis,
    statement_identity: NativeIdentity,
    statement: DefinitionPayload,
    title: Option<String>,
    details: RequestWorkDetails,
) -> CurrentRequestWorkEntry {
    let title = title.unwrap_or_else(|| t!("view.current_request_work.entry.title", session = &actor.session.id));
    CurrentRequestWorkEntry {
        observation_key,
        observed_at,
        actor,
        database,
        scope,
        statement_identity,
        statement,
        title,
        explanation: details.explanation,
        metrics: details.metrics,
        investigation: details.investigation,
        verify: details.verify,
    }
}

#[cfg(test)]
mod tests;
