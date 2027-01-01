//! Keep bounded Managed Instance history tied to the selected owner, epoch and original session.
use crate::instance;
use crate::read_sources::resources::MANAGED_INSTANCE_RESOURCES;
use crate::resources::managed_instance::{
    MAX_MSSQL_MANAGED_INSTANCE_RESOURCE_WINDOW_SECONDS, ManagedInstanceHistoryFrame,
    MssqlManagedInstanceResourceHistory, bounded_budget, owns_target, row_limit, supported_edition,
};
use crate::resources::reads::history::{Window, managed_instance as native};
use crate::rights;
use crate::row::{NativeRow, invalid_data};
use crate::session::{SqlServerSession, StreamQuery};
use culprit_model::time::ObservationBounds;
use culprit_model::{
    Error, ErrorCode, Result, SharedResourceIdentity, SourceFailure, StateSourceCoverage,
    coverage::{SourcePart, WhyPartial},
};
use culprit_protocol::{CollectionBudget, CollectionStop, CollectionSubject, CollectionTarget};
use culprit_protocol::{NativeReadContext, SourcePartition};
pub struct ManagedInstanceSelection {
    owner: SharedResourceIdentity,
    window: Window,
    budget: CollectionBudget,
}

impl ManagedInstanceSelection {
    pub fn budget(&self) -> &CollectionBudget {
        &self.budget
    }
    pub fn new(
        subject: &CollectionSubject,
        bounds: (chrono::DateTime<chrono::Utc>, chrono::DateTime<chrono::Utc>),
        budget: &CollectionBudget,
    ) -> Result<Self> {
        subject.validate()?;
        let CollectionSubject::Shared { resource } = subject else { return Err(invalid_data()) };
        if !owns_target(&CollectionTarget::Shared(resource.clone())) {
            return Err(invalid_data());
        }
        let (from, until) = bounds;
        if until - from > chrono::Duration::seconds(MAX_MSSQL_MANAGED_INSTANCE_RESOURCE_WINDOW_SECONDS) {
            return Err(Error::new(
                ErrorCode::Unsupported,
                culprit_model::t!("collection.mssql_managed_instance.window"),
            ));
        }
        let budget = bounded_budget(budget);
        budget.validate()?;
        Ok(Self { owner: resource.clone(), window: Window::new(from, until)?, budget })
    }
}
struct Original {
    observation: instance::Observation,
    context: Option<instance::Context>,
    connection: u64,
    observed_at: String,
}
fn connection<R: SqlServerSession>(reader: &R) -> Result<u64> {
    reader.connection_generation().filter(|value| *value > 0).ok_or_else(|| CollectionStop::SourceUnavailable.error())
}
fn require_connection<R: SqlServerSession>(reader: &R, expected: u64) -> Result<()> {
    if connection(reader)? == expected { Ok(()) } else { Err(CollectionStop::SourceChanged.error()) }
}
fn unsupported() -> Error {
    Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported"))
}

pub struct Capture {
    selection: ManagedInstanceSelection,
    original: Option<Original>,
}

impl Capture {
    pub fn new(selection: ManagedInstanceSelection) -> Self {
        Self { selection, original: None }
    }

    pub async fn observe<S: SqlServerSession>(
        &mut self,
        io: &mut S,
        stream: impl AsyncFnOnce(&mut S, StreamQuery) -> Result<Vec<NativeRow>>,
    ) -> Result<ManagedInstanceHistoryFrame> {
        self.original = None;
        let before = instance::observe(io).await?;
        let owner = before.identity().ok_or_else(unsupported)?.clone();
        let target = CollectionTarget::Shared(owner.clone());
        if self.selection.owner != owner {
            return Err(CollectionStop::SourceChanged.error());
        }
        let generation = connection(io)?;
        // No other edition has this history.
        let layout = if supported_edition(before.edition) {
            native::layout(io, before.major).await?
        } else {
            native::Layout::unsupported()
        };
        require_connection(io, generation)?;
        let selected = &self.selection.window;
        let (context, observed_at, coverage, native_rows, records) = if layout.available() {
            let context = before.context(io).await?.ok_or_else(unsupported)?;
            require_connection(io, generation)?;
            let query = native::HistoryRead::new(selected, &layout, row_limit(&self.selection.budget))?;
            let rows = stream(io, query.stream()).await?;
            let read = query.finish(rows, &context)?;
            if ObservationBounds::new(&before.observed_at, &read.observed_at).is_none() {
                return Err(CollectionStop::SourceChanged.error());
            }
            // The server writes down its resources all the time. If it has nothing about a time, it no longer has it.
            let part = if read.limited {
                Some(SourcePart::FirstRows { of: None })
            } else {
                read.records.is_empty().then_some(SourcePart::Because(WhyPartial::KeptHistory))
            };
            let count = read.records.len() as u32;
            let coverage = StateSourceCoverage::collected(MANAGED_INSTANCE_RESOURCES.id.into(), count).with_part(part);
            (Some(context), read.observed_at, coverage, read.native_rows, read.records)
        } else {
            let failure = SourceFailure::coded(layout.unavailable_code(), rights::MANAGED_INSTANCE_STATE.named);
            let coverage = StateSourceCoverage::unavailable(MANAGED_INSTANCE_RESOURCES.id.into(), failure, None);
            (None, before.observed_at.clone(), coverage, 0, Vec::new())
        };
        require_connection(io, generation)?;
        let current_reader = if let Some(context) = &context {
            Some(Box::new(NativeReadContext {
                target: target.clone(),
                partition: SourcePartition::InstanceLocal {
                    member: Some(owner.clone()),
                    epoch: Some(context.capture_epoch()?),
                },
                observed_from: observed_at.clone(),
                observed_until: observed_at.clone(),
                database_writable: None,
            }))
        } else {
            None
        };
        let history = MssqlManagedInstanceResourceHistory {
            from: selected.from.to_rfc3339(),
            until: selected.until.to_rfc3339(),
            native_engine_edition: before.edition,
            observed_at: observed_at.clone(),
            current_reader,
            coverage,
            native_rows,
            layout: layout.native,
        };
        self.original = Some(Original { observation: before, context, connection: generation, observed_at });
        Ok(ManagedInstanceHistoryFrame { owner, history, samples: records })
    }
    pub async fn verify<S: SqlServerSession>(&self, io: &mut S) -> Result<bool> {
        let before = self.original.as_ref().ok_or_else(invalid_data)?;
        if connection(io)? != before.connection {
            return Ok(false);
        }
        let after = instance::observe(io).await?;
        if connection(io)? != before.connection
            || !before.observation.same_process(&after)
            || ObservationBounds::new(&before.observed_at, &after.observed_at).is_none()
        {
            return Ok(false);
        }
        if let Some(context) = &before.context
            && after.context(io).await?.as_ref() != Some(context)
        {
            return Ok(false);
        }
        Ok(connection(io)? == before.connection)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        instance::fixture::epoch,
        resources::reads::history::managed_instance::fixture::{frame, layout_rows, metadata},
        session::scripted::FakeRead,
    };

    /// The rows say that it's 06:10. If it was already later when the read began, somebody has set the clock back, and
    /// nobody knows which time the intervals belong to.
    #[tokio::test]
    async fn a_history_from_before_its_read_began_is_no_answer() {
        let window = ["2020-01-01T06:00:00Z", "2020-01-01T06:01:00Z"];
        let window: [chrono::DateTime<chrono::Utc>; 2] = window.map(|at| at.parse().unwrap());
        for (began, is_kept) in [("06:09:59", true), ("06:10:00", true), ("06:10:01", false)] {
            let answers = metadata(&format!("2020-01-01T{began}Z"));
            let resource = instance::observation(&answers).unwrap().identity().unwrap().clone();
            let subject = CollectionSubject::Shared { resource };
            let selection =
                ManagedInstanceSelection::new(&subject, window.into(), &CollectionBudget::default()).unwrap();
            let mut io = FakeRead::new(vec![Ok(vec![answers]), Ok(layout_rows()), Ok(vec![epoch(100)])]);
            let rows = vec![frame("2020-01-01T06:00:00Z", "2020-01-01T06:00:15Z")];
            let read = Capture::new(selection).observe(&mut io, async |_: &mut FakeRead, _| Ok(rows)).await;
            match read {
                Ok(read) => assert_eq!((is_kept, read.samples.len()), (true, 1), "{began}"),
                Err(error) => {
                    assert!(!is_kept, "{began}: {error}");
                    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
                }
            }
        }
    }
}
