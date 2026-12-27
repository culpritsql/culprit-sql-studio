//! One current request, its selected statement and its operator rows share an owned native reader. No current
//! point establishes the original Live row or a cross-capture member/process identity.
use crate::activity::reads::held::established_login;
use crate::activity::reads::held::participants::Check;
use crate::plan_capture as mssql;
use crate::plan_capture::layout::{Availability, Layout};
use crate::request_work::progress::{CommandCompletion, MssqlProgress, node_progress};
use crate::row::NativeRow;
use crate::row::{boolean, integer, invalid_data, optional_text, text};
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use culprit_model::time::canonical_time;
use culprit_model::{NativeIdentity, ObservationBounds, Result, i18n::ReportText, message};
use culprit_protocol::CollectionStop;

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
pub mod selected;
pub mod sql;

struct Scope {
    database: i64,
    name: String,
    reader: i64,
    login: String,
    role: Option<String>,
    request_page_server_read_capability: crate::activity::reads::held::page_server_reads::Availability,
}
impl Scope {
    fn read(row: &NativeRow) -> Result<Self> {
        let role = optional_text(row, "database_updateability")?;
        if role.as_deref().is_some_and(|role| !matches!(role, "READ_WRITE" | "READ_ONLY")) {
            return Err(invalid_data());
        }
        let scope = Self {
            database: integer(row, "selected_database_id")?,
            name: text(row, "selected_database_name")?,
            reader: integer(row, "reader_session_id")?,
            login: crate::sql_time::native_time(&text(row, "reader_session_generation")?)?,
            role,
            request_page_server_read_capability: crate::activity::reads::held::page_server_reads::capability(row)?,
        };
        if scope.database <= 0 || scope.reader <= 0 {
            return Err(invalid_data());
        }
        Ok(scope)
    }
    fn matches(&self, other: &Self) -> bool {
        self.database == other.database
            && self.name == other.name
            && self.reader == other.reader
            && self.login == other.login
            && self.role == other.role
            && self.request_page_server_read_capability == other.request_page_server_read_capability
    }
}

pub struct Point {
    row: NativeRow,
    check: Check,
    scope: Scope,
}
pub enum Reading {
    Unknown { at: String, ambiguous: bool },
    Changed { at: String },
    Observed { point: Box<Point>, profiles: Vec<NativeRow>, verified: bool },
}

pub async fn read<R: SqlServerSession>(reader: &mut R, id: u64) -> Result<Reading> {
    let layout = Layout::read_request(reader).await?;
    let generation = reader.connection_generation();
    let mut requests = reader
        .query(
            &sql::request(layout.live_xml == Availability::Available, layout.request_page_server_read_capability),
            vec![SqlParameter::Integer(id as i64)],
            2,
        )
        .await
        .map_err(ReadError::into_error)?;
    if generation != reader.connection_generation() {
        return Err(CollectionStop::SourceChanged.error());
    }
    let row = if requests.len() == 1 {
        requests.remove(0)
    } else {
        return Err(invalid_data());
    };
    let count = integer(&row, "request_count")?;
    if count > 2 {
        return Err(invalid_data());
    }
    let at = canonical_time(&text(&row, "observed_at")?)?;
    if count != 1 {
        return Ok(Reading::Unknown { at, ambiguous: count > 1 });
    }
    if !boolean(&row, "session_established")? {
        return Ok(Reading::Changed { at });
    }
    let check = Check::decode(&row)?;
    let scope = Scope::read(&row)?;
    if scope.request_page_server_read_capability != layout.request_page_server_read_capability {
        return Err(CollectionStop::SourceChanged.error());
    }
    let Some((key, statement)) = check.selector() else {
        return Ok(Reading::Changed { at });
    };
    if !established_login(&key.session.generation) {
        return Ok(Reading::Changed { at });
    }
    if key.session.id != id.to_string()
        || statement.qualifiers.get("database_id").and_then(|id| id.parse::<i64>().ok()) != Some(scope.database)
    {
        return Err(invalid_data());
    }
    let point = Box::new(Point { row, check, scope });
    let Some((_, Some(plan))) = point.check.identities(&point.check) else {
        return Ok(Reading::Observed { point, profiles: vec![], verified: false });
    };
    if layout.profiles != Availability::Available || point.scope.role.is_none() {
        return Ok(Reading::Observed { point, profiles: vec![], verified: false });
    }
    let parameters = parameters(&key, &statement, &plan)?;
    let rows = reader.query(&sql::profiles(), parameters, sql::MAX_NODES + 2).await.map_err(ReadError::into_error)?;
    if generation != reader.connection_generation() {
        return Err(CollectionStop::SourceChanged.error());
    }
    finish(point, rows)
}

fn parameters(
    key: &culprit_model::ActivityKey,
    statement: &NativeIdentity,
    plan: &NativeIdentity,
) -> Result<Vec<SqlParameter>> {
    let request = key.request.as_ref().ok_or_else(invalid_data)?;
    let number = |value: &str| value.parse::<i64>().map(SqlParameter::Integer).map_err(|_| invalid_data());
    let qualifier =
        |name: &str| statement.qualifiers.get(name).ok_or_else(invalid_data).and_then(|value| number(value));
    let named = |handle: &NativeIdentity| {
        handle.for_the_server().map(|handle| SqlParameter::Text(handle.into())).ok_or_else(invalid_data)
    };
    Ok(vec![
        number(&key.session.id)?,
        number(&request.id)?,
        SqlParameter::Text(key.session.generation.clone()),
        SqlParameter::Text(request.generation.clone()),
        named(statement)?,
        named(plan)?,
        qualifier("statement_start_offset")?,
        qualifier("statement_end_offset")?,
        qualifier("database_id")?,
    ])
}

fn finish(point: Box<Point>, rows: Vec<NativeRow>) -> Result<Reading> {
    let mut guard = None;
    let mut profiles = Vec::new();
    for row in rows {
        match text(&row, "row_kind")?.as_str() {
            "guard" if guard.is_none() => guard = Some(row),
            "profile" => profiles.push(row),
            _ => return Err(invalid_data()),
        }
    }
    if profiles.len() > sql::MAX_NODES {
        return Err(CollectionStop::RowLimit.error());
    }
    let guard = guard.ok_or_else(invalid_data)?;
    if !boolean(&guard, "session_established")? {
        return Ok(Reading::Changed { at: canonical_time(&text(&guard, "observed_at")?)? });
    }
    let check = Check::decode(&guard)?;
    let scope = Scope::read(&guard)?;
    if integer(&guard, "request_count")? != 1
        || !check.matches_check(&point.check)
        || !scope.matches(&point.scope)
        || ObservationBounds::new(&point.check.at, &check.at).is_none()
    {
        return Ok(Reading::Changed { at: check.at });
    }
    let mut nodes = std::collections::BTreeSet::new();
    for profile in &profiles {
        let node = integer(profile, "node_id")?;
        if node < 0 || node > u32::MAX as i64 || !nodes.insert(node) {
            return Err(invalid_data());
        }
    }
    let verified = point.scope.role.is_some();
    Ok(Reading::Observed { point, profiles, verified })
}

pub fn present(session: &str, reading: Reading) -> Result<MssqlProgress> {
    let (point, profiles, verified) = match reading {
        Reading::Unknown { at, ambiguous } => {
            let mut progress = MssqlProgress::unobserved(session, at);
            if ambiguous {
                progress.note = Some(message!("provider.mssql.progress.ambiguous_request").into());
            }
            return Ok(progress);
        }
        Reading::Changed { at } => {
            let mut progress = MssqlProgress::unobserved(session, at);
            progress.note = Some(message!("provider.mssql.progress.changed_request").into());
            return Ok(progress);
        }
        Reading::Observed { point, profiles, verified } => (point, profiles, verified),
    };
    let row = &point.row;
    let mut progress = MssqlProgress::unobserved(session, point.check.at.clone());
    progress.running = Some(true);
    progress.state = row.str("status");
    progress.wait = row.str("wait_type");
    progress.wait_ms = row.f64("wait_time").filter(|value| *value > 0.0);
    progress.elapsed_ms = row.f64("elapsed_ms");
    progress.cpu_ms = row.f64("cpu_ms");
    progress.logical_reads = row.f64("logical_reads");
    progress.statement = row.str("statement_text").map(|sql| sql.trim().to_owned());
    if !verified {
        progress.note = Some(message!("provider.mssql.progress.unverified_request").into());
        return Ok(progress);
    }
    progress.page_server_reads = crate::activity::reads::held::page_server_reads::count(row)?.map(String::from);
    let hash = point.check.query_hash().map(|hash| format!("0x{hash}"));
    let parse = |field| row.str(field).and_then(|xml| mssql::parse_native_statement(&xml, hash.as_deref()).ok());
    progress.plan = parse("live_plan")
        .or_else(|| parse("cached_plan"))
        .map(|mut plan| {
            plan.edit_portable(|plan| {
                plan.raw = None;
                Ok(())
            })?;
            Ok::<_, culprit_model::Error>(plan)
        })
        .transpose()?;
    if let Some(plan) = &progress.plan {
        let ids = plan.nodes().into_iter().map(|node| node.id).collect::<std::collections::BTreeSet<_>>();
        if profiles.iter().all(|row| row.f64("node_id").is_some_and(|id| ids.contains(&(id as u32)))) {
            progress.nodes = node_progress(profiles.iter(), Some(plan.portable()))?;
        }
    }
    progress.command_completion = CommandCompletion::from_row(row);
    if boolean(row, "being_changed")? {
        progress.note = Some(message!("provider.mssql.progress.being_changed").into());
    } else if progress.nodes.is_empty() {
        progress.note = Some(if progress.plan.is_none() || !profiles.is_empty() {
            message!("provider.mssql.progress.unverified_request").into()
        } else {
            no_profiling()
        });
    }
    Ok(progress)
}

pub fn no_profiling() -> ReportText {
    message!("provider.mssql.progress.no_profiling").into()
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod operator_tests;

#[cfg(test)]
mod selected_tests;

#[cfg(test)]
mod read_tests;
