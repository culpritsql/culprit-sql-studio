//! Bind cache entries, statement handles and their native owner as one observation.
use crate::plan_cache::memory::{CacheEntryFrame, CacheEntryMemoryFocus};
use crate::plan_cache::reads::{
    cache_entry_memory::{self, Point},
    relational_inputs::Bindings,
};
use crate::{local_source::Context, row::invalid_data, session::SqlServerSession};
use culprit_model::{ObservationBounds, Result};
use culprit_protocol::{CollectionBudget, CollectionStop};

struct Original {
    owner: Context,
    point: Point,
    bindings: Bindings,
}

pub struct Capture {
    host: String,
    port: u16,
    focus: CacheEntryMemoryFocus,
    budget: CollectionBudget,
    original: Option<Original>,
}

impl Capture {
    pub fn new(focus: CacheEntryMemoryFocus, budget: CollectionBudget, host: String, port: u16) -> Result<Self> {
        cache_entry_memory::validate(&focus, &budget)?;
        Ok(Self { host, port, focus, budget, original: None })
    }
}
#[async_trait::async_trait]
impl crate::session::FrozenDeclaration for Capture {
    type Frame = CacheEntryFrame;
    async fn observe<S: SqlServerSession>(&mut self, io: &mut S) -> Result<CacheEntryFrame> {
        self.original = None;
        let before = Context::read(io, &self.host, self.port).await?;
        before.require_azure_primary()?;
        if !before.is_qualified()
            || culprit_protocol::database_resource_id(&before.activity.database)?
                != self.focus.context.target.telemetry_id()?
            || before.source_partition()? != self.focus.context.partition
            || self.focus.context.database_writable.is_some_and(|role| before.activity.writable != Some(role))
            || self.focus.statements.iter().any(|statement| statement.database_id != before.database_id)
            || ObservationBounds::new(&self.focus.context.observed_until, &before.activity.at).is_none()
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        let point = cache_entry_memory::read(io, &self.focus, &self.budget).await?;
        if ObservationBounds::new(&before.activity.at, &point.at).is_none()
            || ObservationBounds::new(&self.focus.context.observed_until, &point.at).is_none()
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        let mut bindings = Bindings::default();
        for entry in &point.entries {
            for statement in &entry.statements {
                if !bindings.admit(&statement.context)? {
                    return Err(CollectionStop::RowLimit.error());
                }
            }
        }
        let frame = CacheEntryFrame {
            focus: self.focus.clone(),
            target: before.activity.database.clone().into(),
            partition: before.source_partition()?,
            at: point.at.clone(),
            entries: point.entries.clone(),
        };
        self.original = Some(Original { owner: before, point, bindings });
        Ok(frame)
    }

    async fn verify<S: SqlServerSession>(&self, io: &mut S) -> Result<bool> {
        let Original { owner: before, point: original, bindings } = self.original.as_ref().ok_or_else(invalid_data)?;
        let current = cache_entry_memory::read(io, &self.focus, &self.budget).await?;
        if !cache_entry_memory::same_bindings(original, &current)
            || ObservationBounds::new(&original.at, &current.at).is_none()
        {
            return Ok(false);
        }
        bindings.require_verified(io).await?;
        let after = before.recheck(io, &self.host, self.port).await?;
        match before.completed(&after) {
            Ok(context) => Ok(context.has_qualified_local_owner()
                && ObservationBounds::new(&current.at, &context.observed_until).is_some()),
            Err(error) if CollectionStop::from_error(&error) == CollectionStop::SourceChanged => Ok(false),
            Err(error) => Err(error),
        }
    }
}
