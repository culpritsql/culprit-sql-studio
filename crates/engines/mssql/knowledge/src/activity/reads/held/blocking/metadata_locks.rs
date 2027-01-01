//! Selected schema-lock details reuse this held Activity reader and its exact final native context guard.
use super::*;
use crate::activity::locks::MssqlActivityLock;
use crate::activity::locks::{
    MssqlLockTransaction, MssqlObjectLockAvailability, MssqlObjectLockBlocker, MssqlObjectLockMode,
    MssqlObjectLockPoint, MssqlObjectLockResource, MssqlObjectLockWaitEdge,
};
use crate::session::ReadError;
use crate::sql_parameter::SqlParameter;
use culprit_protocol::MAX_FOCUSED_LOCK_SNAPSHOT_ROWS;
use culprit_protocol::activity::LockWait;
use culprit_protocol::activity::NativeBlockingOwnerContext;
use data::{NativeLock, Snapshot};
use std::collections::BTreeMap;
pub mod data;
#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
pub mod proof;
pub mod sql;

// Conservative native buffering admission; no page/caller limit is raised. Native manager work remains Unqualified.
const GUARD_BYTES: u32 = 4096;
const ACTOR_BYTES: u32 = 1024;
const ENTRY_BYTES: u32 = 4096;
pub fn selected(frame: &ActivityFrame, key: &ActivityKey) -> bool {
    let original_is_waiting =
        frame.records.iter().any(|row| &row.facts.key == key && row.facts.waiting_on_lock == Some(true));
    original_is_waiting
        && frame.records.iter().any(|row| {
            row.facts.waiting_on_lock == Some(true)
                && row
                    .facts
                    .wait
                    .as_ref()
                    .and_then(|wait| wait.native_type.as_deref())
                    .is_some_and(|wait| matches!(wait, "LCK_M_SCH_S" | "LCK_M_SCH_M"))
        })
}
pub fn snapshot_limit(frame: &ActivityFrame, budget: &CollectionBudget) -> Option<u32> {
    let actors = u32::try_from(frame.records.len()).ok()?;
    if actors == 0
        || actors > MAX_BLOCKING_PARTICIPANTS
        || actors + 1 > budget.max_snapshot_rows
        || frame.records.iter().map(|row| &row.facts.key.session.id).collect::<BTreeSet<_>>().len()
            != frame.records.len()
    {
        return None;
    }
    let bytes = budget.page_bytes.checked_sub(GUARD_BYTES + actors * ACTOR_BYTES)?;
    let limit =
        (bytes / ENTRY_BYTES).saturating_sub(1).min(budget.max_snapshot_rows).min(MAX_FOCUSED_LOCK_SNAPSHOT_ROWS);
    (limit > 0).then_some(limit)
}
/// The database and the number of each object that one of these sessions waits for. The server can hold a lock on each of a
/// million tables, and the list has only those on these.
fn waited_objects(frame: &ActivityFrame) -> BTreeSet<(i32, i32)> {
    let waiting = frame.records.iter().filter(|row| row.facts.waiting_on_lock == Some(true));
    let resources = waiting.filter_map(|row| row.facts.wait.as_ref()).flat_map(|wait| &wait.identified_resources);
    resources.filter_map(|resource| super::locked_objects::locked_object(&resource.native.id)).collect()
}
fn selectors(frame: &ActivityFrame) -> Result<String> {
    let mut sessions = BTreeSet::new();
    let mut xml = String::from("<activity>");
    for (ordinal, row) in frame.records.iter().enumerate() {
        let key = &row.facts.key;
        let session = key.session.id.parse::<i16>().map_err(|_| invalid())?;
        if session <= 0 || session.to_string() != key.session.id || !sessions.insert(&key.session) {
            return Err(invalid());
        }
        let login = crate::sql_time::native_time(&key.session.generation)?;
        let request =
            key.request.as_ref().map(|request| request.id.parse::<i32>()).transpose().map_err(|_| invalid())?;
        if request.is_some_and(|request| request < 0) {
            return Err(invalid());
        }
        xml.push_str(&format!(
            "<row ordinal=\"{ordinal}\" session=\"{session}\" login=\"{login}\" request=\"{}\"/>",
            request.unwrap_or(-1)
        ));
    }
    for (database, id) in waited_objects(frame) {
        xml.push_str(&format!("<object database=\"{database}\" id=\"{id}\"/>"));
    }
    xml.push_str("</activity>");
    Ok(xml)
}
/// A schema wait selected from the same complete, scoped census as the text lookup.
pub(super) struct Selection {
    owner: crate::local_source::Context,
    limit: u32,
}

impl Selection {
    pub(super) fn for_wait(
        owner: &crate::local_source::Context,
        frame: &ActivityFrame,
        actor: &ActivityKey,
        budget: &CollectionBudget,
    ) -> Option<Self> {
        if !BlockingScope::shows_schema_locks(&owner.activity) || !selected(frame, actor) {
            return None;
        }
        let limit = snapshot_limit(frame, budget)?;
        Some(Self { owner: owner.clone(), limit })
    }

    /// Enrich a verified chain only when both endpoint snapshots are tied to the same
    /// session and the native server, process and database are still the ones observed.
    pub(super) async fn attach_to<R: SqlServerSession>(
        self,
        reader: &mut ActivityReader<R>,
        completed: &mut CompletedActivityFrame,
    ) -> Result<()> {
        let frame = &completed.frame;
        let targets = selectors(frame)?;
        let parameters = || vec![SqlParameter::Text(targets.clone()), SqlParameter::Integer(i64::from(self.limit))];
        let rows = frame.records.len() + 1;
        let connection = self.owner.connection_generation();
        reader.require_blocking_connection(connection)?;
        let first = reader.io.query(&sql::query(), parameters(), rows).await.map_err(ReadError::into_error)?;
        reader.require_blocking_connection(connection)?;
        let first = Snapshot::decode(first, frame, self.limit)?;
        let (last, owner) = crate::local_source::instance_batch::read(
            &mut reader.io,
            &reader.host,
            reader.port,
            &sql::settled(),
            parameters(),
            rows,
        )
        .await?;
        reader.require_blocking_connection(connection)?;
        let last = Snapshot::decode(last, frame, self.limit)?;
        let verified = reader.census_scope.native_context(&self.owner, &owner)?;
        let interval = ObservationBounds::new(&completed.context.observed_until, &verified.observed_until)
            .ok_or_else(|| CollectionStop::SourceChanged.error())?;
        if !owner.database_wide
            || !owner.is_qualified()
            || !interval.contains(&first.at)
            || !interval.contains(&last.at)
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        attach(&mut completed.frame, &first, &last)?;
        completed.context.observed_until.clone_from(&verified.observed_until);
        completed.snapshot.observed_until.clone_from(&verified.observed_until);
        completed.action_context = Some(verified);
        Ok(())
    }
}

pub fn attach(frame: &mut ActivityFrame, first: &Snapshot, last: &Snapshot) -> Result<()> {
    if first.limit != last.limit || ObservationBounds::new(&first.at, &last.at).is_none() {
        return Err(CollectionStop::SourceChanged.error());
    }
    let additions = proof::points(frame, first, last)?;
    for (ordinal, locks) in additions {
        frame.records[ordinal]
            .facts
            .wait
            .as_mut()
            .ok_or_else(invalid)?
            .resources
            .get_or_insert_with(Vec::new)
            .extend(locks.into_iter().map(|lock| lock.map_native(|point| MssqlActivityLock::Object(Box::new(point)))));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
