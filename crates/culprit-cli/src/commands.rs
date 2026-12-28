//! Command execution lives in focused functions so the async dispatcher does not reserve every command's stack frame.

use std::path::PathBuf;

use culprit_model::{
    Engine, ResolvedServer, ServerInfo, Severity,
    error::{Error, Result},
    finding::LockedCheck,
    interactive::ExplainMode,
    t,
};
use culprit_workspace::Workspace;

use crate::output::Out;
use crate::report_target::ReportTarget;
use crate::{
    ChangesArgs, ExplainArgs, FindingsArgs, ReportSource, RunArgs, SavedCommand, ScanArgs, TopArgs, fail_code, load,
    select_report_source,
};

pub(super) async fn doctor(ws: &Workspace, connection: &str, out: &Out) -> Result<u8> {
    let (info, attempt) = ws.observed_connection_probe(connection).await?;
    let server = match attempt.require_connected() {
        Ok(server) => server,
        Err(error) => {
            out.observed_probe(&attempt, ws.roster())?;
            return Err(error);
        }
    };
    let engine = ws.roster().require(&info.engine)?;
    let (server, locked) = doctor_checks(server, engine, |server| ws.locked_checks(server))?;
    out.doctor(&info, server, &locked, Some(&attempt.acquisition))?;
    out.current_acquisition(&attempt.acquisition);
    Ok(0)
}

fn doctor_checks(
    server: &ServerInfo,
    engine: Engine,
    locked_checks: impl FnOnce(&ServerInfo) -> Vec<LockedCheck>,
) -> Result<(ResolvedServer<'_>, Vec<LockedCheck>)> {
    let server = ResolvedServer::open(server, engine)?;
    let locked = locked_checks(server.wire());
    Ok((server, locked))
}

pub(super) async fn scan(ws: &Workspace, args: ScanArgs, out: &Out) -> Result<u8> {
    out.progress(&t!("cli.scanning", connection = &args.connection));
    let connections = ws.connections();
    let connection = connections.select(&args.connection)?;
    let mut source = ws.local_saved_report_for(&connection)?;
    let selected = &mut source;
    let attempt = ws.scan_attempt(|operation| crate::scan_capture::scan(ws, selected, &args, operation)).await?;
    let (report, _) = finish_scan(attempt, out)?;
    let admitted = culprit_workspace::resolve_report(&report, ws.roster())?;
    out.scan(&admitted, args.full, &source.reports_directory())?;
    Ok(fail_code(&report, args.fail_on))
}

pub(super) fn finish_scan<T>(
    attempt: culprit_workspace::ProjectedRead<T>,
    out: &Out,
) -> Result<(T, Option<culprit_core::ProviderAcquisitionReport>)> {
    let result = attempt.result.inspect_err(|error| {
        if let Some(current) = &attempt.acquisition {
            out.acquisition_failure(current, error);
        }
    })?;
    Ok((result, attempt.acquisition))
}

pub(super) fn findings(ws: &Workspace, args: FindingsArgs, out: &Out) -> Result<u8> {
    let source = select_report_source(ws, &args.connection, args.report.as_deref())?;
    let target = source.target(&args.connection);
    let report = source.read(ws, &args.connection)?;
    let min = args.min_severity.unwrap_or(Severity::Low);
    out.findings(&culprit_workspace::resolve_report(&report, ws.roster())?, min, target)?;
    Ok(0)
}

pub(super) fn show(
    ws: &Workspace,
    connection: String,
    finding: String,
    report: Option<PathBuf>,
    out: &Out,
) -> Result<u8> {
    let source = select_report_source(ws, &connection, report.as_deref())?;
    let target = source.target(&connection);
    let select = |report: culprit_workspace::ReportSelection<'_>| {
        report.finding_index_as_published(&finding).ok_or_else(|| {
            let message = match target {
                ReportTarget::File(_) => t!("engine.brief.no_finding", id = &finding),
                ReportTarget::Saved(alias) => t!("engine.share.no_finding", id = &finding, name = alias),
            };
            let error = Error::not_found(message);
            match target.arguments() {
                Some(args) => error.with_hint(t!("cli.list_findings", connection = args)),
                None => error,
            }
        })
    };
    let (report, index) = match source {
        ReportSource::File(path) => ws.reports().select_from_file(path, select)?,
        ReportSource::Saved(source) => source.select(select)?.ok_or_else(|| crate::no_saved_report(&connection))?,
        ReportSource::Alias => ws
            .reports()
            .select_from_latest(&connection, Default::default(), select)?
            .ok_or_else(|| crate::no_saved_report(&connection))?,
    };
    let admitted = culprit_workspace::resolve_report(&report, ws.roster())?;
    out.show_in(&admitted, index)?;
    Ok(0)
}

pub(super) fn top(ws: &Workspace, args: TopArgs, out: &Out) -> Result<u8> {
    let report = load(ws, &args.connection, args.report.as_ref())?;
    let admitted = culprit_workspace::resolve_report(&report, ws.roster())?;
    out.top_in(&admitted, args.by, args.limit)?;
    Ok(0)
}

pub(super) async fn run_query(ws: &Workspace, args: RunArgs, out: &Out) -> Result<u8> {
    let rs = ws.execution().run(&args.connection, &args.sql, args.limit, args.yes_execute_on_production).await?;
    out.result_set(&rs);
    Ok(0)
}

pub(super) async fn saved(ws: &Workspace, command: SavedCommand, out: &Out) -> Result<u8> {
    match command {
        SavedCommand::List => out.saved_queries(&ws.queries().list()?),
        SavedCommand::Show { name } => out.saved_query(&ws.queries().get(&name)?),
        SavedCommand::Add { name, sql, file, connection, description } => {
            let sql = match (sql, file) {
                (Some(sql), _) => sql,
                (None, Some(path)) => crate::input::sql(&path)?,
                (None, None) => return Err(culprit_model::error::Error::invalid(t!("cli.saved.pass_sql"))),
            };
            let query = culprit_workspace::saved::SaveQuery { name, sql, connection, description, previous_name: None };
            out.saved_query(&ws.queries().put(query)?);
        }
        SavedCommand::Rm { name } => {
            ws.queries().delete(&name)?;
            out.done(&t!("cli.saved.forgot", name = &name));
        }
        SavedCommand::Run { name, connection, limit, yes_execute_on_production } => {
            let rs = ws.execution().run_saved(&name, connection.as_deref(), limit, yes_execute_on_production).await?;
            out.result_set(&rs);
        }
    }
    Ok(0)
}

pub(super) async fn catalog(ws: &Workspace, connection: &str, out: &Out) -> Result<u8> {
    out.catalog(&ws.execution().catalog(&ws.connections().select(connection)?).await?);
    Ok(0)
}

pub(super) fn drift(ws: &Workspace, a: String, b: String, out: &Out) -> Result<u8> {
    let side = |name: &str| -> Result<_> {
        let source = select_report_source(ws, name, None)?;
        let from_file = matches!(source, ReportSource::File(_));
        let mut report = source.read(ws, name)?;
        if !from_file {
            report.snapshot.connection = name.to_string();
        }
        Ok(report)
    };
    let left = side(&a)?;
    let right = side(&b)?;
    let drift = culprit_workspace::drift_reports_in(&left, &right, ws.roster())?;
    out.drift(&drift, ws.roster())?;
    Ok(0)
}

pub(super) async fn changes(ws: &Workspace, args: ChangesArgs, out: &Out) -> Result<u8> {
    let connections = ws.connections();
    let connection = connections.select(&args.connection)?;
    let source = ws.local_saved_report_for(&connection)?;
    let changes = source.changes(&args.request()).await?;
    out.changes(&changes, ws.roster())?;
    Ok(0)
}

pub(super) fn indexes(ws: &Workspace, connection: String, out: &Out) -> Result<u8> {
    let report = load(ws, &connection, None)?;
    let admitted = culprit_workspace::resolve_report(&report, ws.roster())?;
    out.index_advice(&admitted)?;
    Ok(0)
}

pub(super) fn analyze(ws: &Workspace, file: PathBuf, connection: Option<String>, out: &Out) -> Result<u8> {
    let mut report = ws.reports().analyze_file(&file)?;
    if let Some(name) = connection {
        report.snapshot.connection = name;
    }
    out.findings(&culprit_workspace::resolve_report(&report, ws.roster())?, Severity::Low, ReportTarget::File(&file))?;
    Ok(0)
}

pub(super) async fn explain(ws: &Workspace, args: ExplainArgs, out: &Out) -> Result<u8> {
    if args.last_actual || args.query_id.is_some() && !args.analyze && args.with_index.is_empty() {
        let query_id = args.query_id.as_deref().unwrap_or_default();
        let request =
            culprit_workspace::QueryPlanRequest { query_id, plan_id: args.plan_id.as_deref(), report_id: None };
        let execution = ws.execution();
        let plan = if args.last_actual {
            execution.last_actual_plan(&args.connection, request).await?
        } else {
            execution.query_plan(&args.connection, request).await?
        };
        out.prepared_plan(&plan)?;
        return Ok(0);
    }
    let given = given_sql(&args)?;
    let connections = ws.connections();
    let connection = connections.select(&args.connection)?;
    let source = ws.local_saved_report_for(&connection)?;
    let sql = match given {
        GivenSql::Text(sql) => sql,
        GivenSql::Query(id) => query_text(&source, &args.connection, id)?,
    };
    let plan = if !args.with_index.is_empty() {
        source.explain_hypothetical(&sql, &args.with_index).await?
    } else {
        let mode = if args.analyze { ExplainMode::Analyze } else { ExplainMode::Estimated };
        source.explain(&sql, mode).await?
    };
    out.plan_in(ws.plan_view(&plan)?)?;
    Ok(0)
}

enum GivenSql<'a> {
    Text(String),
    Query(&'a str),
}

fn given_sql(args: &ExplainArgs) -> Result<GivenSql<'_>> {
    if let Some(sql) = &args.sql {
        return Ok(GivenSql::Text(sql.clone()));
    }
    if let Some(file) = &args.file {
        return crate::input::sql(file).map(GivenSql::Text);
    }
    args.query_id.as_deref().map(GivenSql::Query).ok_or_else(|| Error::invalid(t!("cli.explain.pass_sql")))
}

/// The text of a query in the connection's latest report.
fn query_text(source: &culprit_workspace::LocalSavedReport<'_>, connection: &str, id: &str) -> Result<String> {
    let report = source.report()?.ok_or_else(|| crate::no_saved_report(connection))?;
    let query = report.snapshot.workload.as_ref().and_then(|workload| workload.query(id));
    query.map(|query| query.text.clone()).ok_or_else(|| Error::not_found(t!("cli.explain.no_query", id = id)))
}

#[cfg(test)]
mod doctor_tests {
    use culprit_model::{ResolvedServer, ServerInfo};

    use super::*;
    use culprit_portable_roster::builtin_roster;

    #[test]
    fn mismatched_server_is_refused_before_locked_checks() {
        let wire: serde_json::Value =
            serde_json::from_str(include_str!("../../../fixtures/postgres-demo.json")).unwrap();
        let server: ServerInfo = serde_json::from_value(wire["server"].clone()).unwrap();
        let roster = builtin_roster();
        let wrong = roster.require(&culprit_portable_roster::engine_ids::MYSQL).unwrap();
        let expected = ResolvedServer::open(&server, wrong).err().unwrap();
        let error = doctor_checks(&server, wrong, |_| panic!("checks ran for an unadmitted server")).err().unwrap();
        assert_eq!(serde_json::to_value(error).unwrap(), serde_json::to_value(expected).unwrap());

        let owner = roster.require(&server.engine).unwrap();
        let (resolved, locked) = doctor_checks(&server, owner, |wire| {
            assert!(std::ptr::eq(wire, &server));
            vec![]
        })
        .unwrap();
        assert_eq!(resolved.engine(), owner);
        assert!(locked.is_empty());
    }
}
