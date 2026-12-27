//! Interpret a selected replication read against its original scope and population.

use culprit_model::{
    SourceOutcome, StateSourceCoverage,
    replication::{ReplicationEntry, ReplicationField, ReplicationFieldGroup, ReplicationReference},
};
use culprit_protocol::NativeReadContext;

pub mod galera;
pub mod group_replication;

pub struct MemberRead<'a, Metadata, Point> {
    pub context: NativeReadContext,
    pub metadata: &'a Metadata,
    pub sources: &'a [StateSourceCoverage],
    pub native_rows: u32,
    pub observations: &'a [MemberRow<'a, Point>],
    pub read_complete: bool,
}

pub struct MemberRow<'a, Point> {
    pub source: &'a str,
    pub key: &'a str,
    pub point: &'a Point,
}

impl<Point> MemberRow<'_, Point> {
    fn reference(&self) -> ReplicationReference {
        ReplicationReference { source: self.source.into(), observation_key: self.key.into() }
    }
}

/// A member report's display contract. The owner selects its public fields for both surfaces.
pub(crate) struct MemberReportView<'a> {
    pub(crate) title: &'a str,
    pub(crate) summary: &'a str,
    pub(crate) sources: &'a [SourceOutcome],
    pub(crate) limitations: &'a [String],
    pub(crate) original_read_bounds: Option<(&'a str, &'a str)>,
    pub(crate) read_complete: bool,
    pub(crate) native_rows: Option<u32>,
    pub(crate) observed_rows: u32,
    pub(crate) entries_limited: bool,
    pub(crate) entries: &'a [ReplicationEntry],
    pub(crate) public_fields: &'static [&'static str],
    pub(crate) compact_only_fields: &'static [&'static str],
    pub(crate) public_group_fields: &'static [&'static str],
}

#[derive(Clone, Copy)]
pub(crate) enum MemberReportSurface {
    Text,
    Compact,
}

impl MemberReportView<'_> {
    pub(crate) fn fields<'a>(
        &self,
        entry: &'a ReplicationEntry,
        surface: MemberReportSurface,
    ) -> impl Iterator<Item = &'a ReplicationField> + use<'a> {
        let public = self.public_fields;
        let compact_only = self.compact_only_fields;
        entry.fields.iter().filter(move |field| {
            public.contains(&field.key.as_str())
                || matches!(surface, MemberReportSurface::Compact) && compact_only.contains(&field.key.as_str())
        })
    }

    pub(crate) fn group_fields<'a>(
        &self,
        group: &'a ReplicationFieldGroup,
    ) -> impl Iterator<Item = &'a ReplicationField> + use<'a> {
        let public = self.public_group_fields;
        group.fields.iter().filter(move |field| public.contains(&field.key.as_str()))
    }
}
