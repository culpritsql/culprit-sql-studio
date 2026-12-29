//! Which saved rows a capture of a declared read may hold.
use super::{DeclaredRead, Process};
use crate::{facts::MssqlFact, plan_capture::cache::CacheSource};
use culprit_protocol::{DatasetFields, ObservedSample, SourcePartition};

impl DeclaredRead {
    fn of_capture(source: &impl CacheSource) -> Option<Self> {
        let DatasetFields::Native(dataset) = source.state_read()?.dataset else { return None };
        Self::ALL.iter().copied().find(|read| *dataset == read.dataset().into())
    }

    /// Whether the capture is what the read saves: all rows of one database of one server, under the name of the read.
    pub(crate) fn took(self, source: &impl CacheSource) -> bool {
        let (target, partition) = source.target_partition();
        Self::of_capture(source) == Some(self)
            && source.source_name() == self.capture()
            && source.is_plain()
            && target.is_valid()
            && target.database().is_some_and(|database| database.engine == crate::ID)
            && match self.recipe().process {
                Process::Required => matches!(partition, SourcePartition::InstanceLocal { .. }),
                Process::IfKnown => true,
            }
    }
}

/// A row of a declared read stands in a capture of that read, and such a capture has no other row.
pub(crate) fn may_hold<Request, Source, Row>(
    source: &impl CacheSource,
    own: Option<&MssqlFact<Request, Source, Row>>,
    sample: ObservedSample<'_>,
) -> bool {
    match own.and_then(|row| row.declared_read().zip(row.read_row())) {
        Some((read, row)) => {
            read.took(source) && sample.source.as_str() == read.source() && sample.is_plain_at(row.scope())
        }
        None => DeclaredRead::of_capture(source).is_none(),
    }
}
