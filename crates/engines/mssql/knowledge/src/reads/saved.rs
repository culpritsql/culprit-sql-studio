//! Which saved rows a capture of a declared read may hold.
use super::{AnyRow, DeclaredRead, Process, RowsOfReads};
use crate::{capture_recipes::Selects, facts::MssqlFact, plan_capture::cache::CacheSource};
use culprit_protocol::{
    CollectionTarget, ObservedSample, SourcePartition,
    activity::{ActivityLock, RequestPoint, RequestSession},
    recipes::RecipeSubject,
};

impl DeclaredRead {
    pub(crate) fn of_capture(source: &impl CacheSource) -> Option<Self> {
        let dataset = source.state_read()?.dataset;
        Self::ALL.iter().copied().find(|read| *dataset == read.dataset().map_native(Into::into))
    }

    /// Whether this is a database, a server or an elastic pool of SQL Server, whichever the read asks about.
    pub(crate) fn asks_about(self, target: &CollectionTarget) -> bool {
        target.engine() == crate::ID
            && self.recipe().subjects.iter().any(|subject| match (subject, target) {
                (RecipeSubject::Database | RecipeSubject::DatabaseWhenAsked, CollectionTarget::Database(_)) => true,
                (RecipeSubject::Shared(kind), CollectionTarget::Shared(resource)) => *kind == resource.kind,
                _ => false,
            })
    }

    /// Whether its captures have a scope, which proves on its own whose rows they hold.
    fn asks_about_an_object(self) -> bool {
        matches!(self.recipe().selects, Selects::Focused(_))
    }

    /// A host can name the capture of a whole list as it likes. The rows of one object or one process say less about
    /// themselves, so their capture has the name of the read.
    fn needs_its_name(self) -> bool {
        self.asks_about_an_object() || self.saved().process == Process::Required
    }

    /// Whether the capture is what the read saves: all rows of one owner that the read asks. It's called after the read, or
    /// after its only source.
    pub(crate) fn took(self, source: &impl CacheSource) -> bool {
        let (target, partition) = source.target_partition();
        Self::of_capture(source) == Some(self)
            && (!self.needs_its_name() || [self.capture(), self.source()].contains(&source.source_name()))
            && (self.asks_about_an_object() || source.is_plain())
            && target.is_valid()
            && self.asks_about(target)
            && match self.saved().process {
                Process::Required => matches!(partition, SourcePartition::InstanceLocal { .. }),
                Process::IfKnown => true,
            }
    }

    /// Whether the sample stands where the read saves such a row.
    pub(crate) fn holds(self, source: &impl CacheSource, row: &dyn AnyRow, sample: ObservedSample<'_>) -> bool {
        self.took(source) && sample.source.as_str() == self.source() && sample.is_plain_at(row.scope())
    }
}

/// A row of a declared read stands in a capture of that read, and such a capture has no other row.
pub(crate) fn may_hold<Session: RequestSession, Lock: ActivityLock, Source, Row>(
    source: &impl CacheSource,
    own: Option<&MssqlFact<RequestPoint<Session, Lock>, Source, Row>>,
    sample: ObservedSample<'_>,
) -> bool {
    match own.and_then(|row| row.declared_read().zip(row.read_row())) {
        Some((read, row)) => read.holds(source, row, sample),
        // A capture of definitions holds no sample at all.
        None => DeclaredRead::of_capture(source).is_none() && source.cache_read().is_none(),
    }
}

#[cfg(test)]
mod tests;
