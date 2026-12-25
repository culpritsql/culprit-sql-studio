//! One batched original-session cohort, in the existing metadata dispatch. Unknown scope/count never selects a request.
use super::*;
use crate::activity::MssqlActivityPoint;
use crate::activity::locks::MssqlBlockingSessionPoint;
use crate::row::NativeRow;
use crate::row::{integer, invalid_data, optional_count, optional_counter, optional_text};
use crate::sql_time::native_time;
use culprit_model::Counter;
use culprit_protocol::activity::NativeBlockingOwnerContext;
pub const MAX_COHORT_SESSIONS: usize = MAX_BLOCKING_LOOKUPS as usize + 1;

/// SQL Server prices an XML list so high that the whole statement would queue for memory behind the victims of a memory
/// incident. Unpacked on its own the list needs no grant, and the rest stays cheap enough for the queue of small queries.
const COHORT_SESSIONS: &str = r#"DECLARE @output_sessions TABLE(session_id int,login_time datetime);
INSERT @output_sessions SELECT oc.x.value('@id[1]','int'),
 CAST(CONVERT(datetime2,oc.x.value('@login[1]','varchar(40)'),126) AS datetime)
 FROM @output_cohort.nodes('/cohort/session') oc(x);
"#;

pub fn query(
    focus: &BlockingLookup,
    identity: super::super::IdentityDetail,
    availability: super::super::page_server_reads::Availability,
) -> Result<(String, String)> {
    Ok((statement(identity, availability), cohort(focus)?))
}

pub(crate) fn statement(
    identity: super::super::IdentityDetail,
    availability: super::super::page_server_reads::Availability,
) -> String {
    use crate::activity::{BLOCKING_OUTPUT_COLUMNS, BLOCKING_OUTPUT_RELATION};
    let rows = super::super::sql::metadata_rows(
        availability,
        &format!(",{BLOCKING_OUTPUT_COLUMNS}"),
        BLOCKING_OUTPUT_RELATION,
    );
    format!(
        "{}DECLARE /* culprit */ @output_cohort xml=CONVERT(xml,@P3), @output_population_visible bit=CASE WHEN HAS_PERMS_BY_NAME(NULL,NULL,'VIEW SERVER PERFORMANCE STATE')=1 THEN 1 ELSE 0 END;\n{}{}",
        super::super::sql::FRAME_CLOCK,
        COHORT_SESSIONS,
        super::super::sql::request_frame_select_with_context(
            &rows,
            identity,
            super::super::sql::QueryPolicy::Activity,
            ""
        )
    )
}
pub fn cohort(focus: &BlockingLookup) -> Result<String> {
    let mut sessions = BTreeSet::from([focus.origin.as_origin().actor.session.clone()]);
    sessions.extend(focus.owner_sessions.iter().cloned());
    if sessions.len() > MAX_COHORT_SESSIONS {
        return Err(CollectionStop::RowLimit.error());
    }
    let mut xml = String::from("<cohort>");
    for session in sessions {
        let id = crate::activity::reads::session_id(&session.id, invalid_data).map_err(|_| invalid_data())?;
        // Existing native datetime normalization rejects quotes, offsets and control text before XML construction.
        let login = native_time(&session.generation)?;
        xml.push_str(&format!("<session id=\"{id}\" login=\"{login}\"/>"));
    }
    xml.push_str("</cohort>");
    Ok(xml)
}
pub fn attach(row: &NativeRow, actor: &mut MssqlActivityPoint) -> Result<()> {
    if super::super::rows::value(row, "output_context_collected").is_err() || actor.waiting_on_lock != Some(true) {
        return Ok(());
    }
    if integer(row, "output_context_collected")? != 1 {
        return Err(invalid_data());
    }
    let owners = actor.wait.as_ref().ok_or_else(invalid_data)?.owners.clone();
    let contexts = owners.into_iter().map(|owner| owner_context(row, owner)).collect::<Result<Vec<_>>>()?;
    let point = MssqlBlockingSessionPoint {
        observed_at: culprit_model::time::canonical_time(&crate::row::text(row, "observed_at")?)?,
        waiter: actor.key.clone(),
        owners: contexts,
    };
    if !point.is_valid_for(&actor.key) {
        return Err(invalid_data());
    }
    let lock = culprit_protocol::activity::LockWait {
        session: actor.key.session.id.clone(),
        mode: None,
        resource: None,
        object: None,
        index: None,
        native: Some(Box::new(crate::activity::locks::MssqlActivityLock::BlockingSession(Box::new(point)))),
    };
    actor.wait.as_mut().ok_or_else(invalid_data)?.resources.get_or_insert_with(Vec::new).push(lock);
    Ok(())
}
fn owner_context(row: &NativeRow, owner: ActivityWaitOwner) -> Result<NativeBlockingOwnerContext> {
    let visible = match super::super::rows::value(row, "output_request_population_visible")? {
        crate::row::Val::Int(1) | crate::row::Val::Bool(true) => true,
        crate::row::Val::Int(0) | crate::row::Val::Bool(false) | crate::row::Val::Null => false,
        _ => return Err(invalid_data()),
    };
    let count = optional_count(row, "output_owner_current_requests")?;
    let mut point = NativeBlockingOwnerContext {
        owner,
        actor: None,
        statement: None,
        native_wait: None,
        wait_ms: None,
        current_requests: count,
        complete_request_population: visible && count.is_some(),
    };
    if visible
        && count == Some(Counter::new(1))
        && let Some(session) = point.owner.session()
    {
        let id = optional_counter(row, "output_owner_request_id")?;
        let generation = optional_text(row, "output_owner_request_generation")?;
        if let (Some(id), Some(generation)) = (id, generation) {
            point.actor = Some(ActivityKey {
                session,
                request: Some(NativeActivityIdentity { id, generation: native_time(&generation)? }),
                transaction: None,
            });
            point.statement = super::super::rows::request_locator_with_prefix(row, "output_owner_")?
                .as_ref()
                .and_then(RequestLocator::statement);
            point.native_wait = optional_text(row, "output_owner_wait_type")?;
            point.wait_ms = optional_count(row, "output_owner_wait_ms")?;
        }
    }
    if !point.is_valid() {
        return Err(invalid_data());
    }
    Ok(point)
}

#[cfg(test)]
mod tests;
