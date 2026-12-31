//! Source families retain independent native availability on the same bounded owner.
use super::*;
use crate::replication::hyperscale::MSSQL_HYPERSCALE_REPLICAS_SOURCE;
use crate::replication::samples::MSSQL_AZURE_REPLICA_STATE_SOURCE;
use culprit_model::{
    Error, ErrorCode, ErrorDetail, SourceFailure, StateSourceCoverage,
    coverage::{HiddenRows, SourcePart, UnreadCount, WhyPartial},
};

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

enum FamilySource {
    Scan(&'static culprit_model::Source),
    TelemetryOnly(&'static str),
}

pub struct SelectedRead {
    pub parts: Vec<Part>,
}

pub enum Part {
    Observed {
        selection: Selection,
        facts: Vec<OwnedSample>,
        /// The numbers that couldn't be read. Their rows are among the facts without them.
        unread: Vec<UnreadCount>,
        /// Why the names of some groups or replicas are missing.
        hidden: Option<HiddenRows>,
        why_partial: Option<WhyPartial>,
        limited: bool,
    },
    Unavailable {
        selection: Selection,
        error: Error,
    },
    NotApplicable {
        selection: Selection,
    },
}

impl Part {
    pub(super) fn observed(selection: Selection, facts: Vec<OwnedSample>, unread: Vec<UnreadCount>) -> Self {
        Self::Observed {
            selection,
            why_partial: why_partial(selection, &facts),
            facts,
            unread,
            hidden: None,
            limited: false,
        }
    }

    pub(super) fn without_names(mut self, names: Option<HiddenRows>) -> Self {
        if let Self::Observed { hidden, .. } = &mut self {
            *hidden = names;
        }
        self
    }

    /// An answer that can't be used costs only the family that gave it. Its statement has completed, so the session
    /// can go on. Every other failure ends the whole read, and above all another owner does.
    pub(super) fn of_family(
        selection: Selection,
        read: Result<(Self, Option<String>)>,
    ) -> Result<(Self, Option<String>)> {
        match read {
            Err(error) if error.refused_answer().is_some() => Ok((Self::Unavailable { selection, error }, None)),
            read => read,
        }
    }

    pub fn record_scan_failure(&self, coverage: &mut Coverage) {
        if let Self::Unavailable { selection, error } = self
            && let FamilySource::Scan(source) = selection.family_source()
        {
            coverage.source_failed(source, error);
        }
    }
}

impl Selection {
    pub fn declared(source: &str) -> Option<Self> {
        [Self::AvailabilityGroup, Self::GeoLinks, Self::Hyperscale, Self::AzureLocalState]
            .into_iter()
            .find(|selected| selected.source() == source)
    }

    fn family_source(self) -> FamilySource {
        match self {
            Self::AvailabilityGroup => FamilySource::Scan(&crate::sources::AVAILABILITY_GROUP_STATE),
            Self::GeoLinks => FamilySource::Scan(&crate::sources::GEO_REPLICATION_LINKS),
            Self::Hyperscale => FamilySource::TelemetryOnly(MSSQL_HYPERSCALE_REPLICAS_SOURCE),
            Self::AzureLocalState => FamilySource::TelemetryOnly(MSSQL_AZURE_REPLICA_STATE_SOURCE),
        }
    }

    pub fn source(self) -> &'static str {
        match self.family_source() {
            FamilySource::Scan(source) => source.name,
            FamilySource::TelemetryOnly(id) => id,
        }
    }
}

impl SelectedRead {
    pub fn remaining(&self, limit: usize) -> usize {
        limit.saturating_sub(
            self.parts
                .iter()
                .map(|part| match part {
                    Part::Observed { facts, .. } => facts.len(),
                    _ => 0,
                })
                .sum::<usize>(),
        )
    }

    pub fn into_records(
        self,
        qualified: bool,
        qualification_error: Option<SourceFailure>,
    ) -> (Vec<ReplicationPoint>, Vec<StateSourceCoverage>) {
        self.into_observations(ReadAuthority::Native { qualified, qualification_error })
    }

    /// A confirmed scan retains query visibility; its separate Collector context supplies no native member proof.
    pub fn into_scan_observations(self) -> (Vec<ReplicationPoint>, Vec<StateSourceCoverage>) {
        self.into_observations(ReadAuthority::Collector)
    }

    fn into_observations(self, authority: ReadAuthority) -> (Vec<ReplicationPoint>, Vec<StateSourceCoverage>) {
        let mut records = Vec::new();
        let mut sources = Vec::new();
        for part in self.parts {
            match part {
                Part::Observed { selection, facts, unread, hidden, why_partial, limited } => {
                    let source = selection.source();
                    let (qualified, qualification_error) = match &authority {
                        ReadAuthority::Collector => (true, None),
                        ReadAuthority::Native { qualified, qualification_error } => {
                            (*qualified, qualification_error.clone())
                        }
                    };
                    let why = why_partial.or((!qualified).then_some(WhyPartial::UnknownServer));
                    let first = limited.then_some(SourcePart::FirstRows { of: None });
                    let mut coverage = StateSourceCoverage::collected(source.into(), facts.len() as u32)
                        .with_part(first.or(why.map(SourcePart::Because)))
                        .with_unread_counts(unread)
                        .without_hidden(hidden);
                    if !qualified {
                        coverage = coverage.with_failure(qualification_error);
                    }
                    sources.push(coverage);
                    records.extend(facts.into_iter().map(|fact| ReplicationPoint { source: source.into(), fact }));
                }
                Part::NotApplicable { selection } => {
                    sources.push(StateSourceCoverage::not_applicable(selection.source().into()));
                }
                Part::Unavailable { selection, error } => {
                    let stopped = match error.detail {
                        Some(ErrorDetail::CollectionStopped(reason)) => Some(reason),
                        _ => None,
                    };
                    let source = StateSourceCoverage::unavailable(
                        selection.source().into(),
                        SourceFailure::of(&error, crate::rights::STATE.named),
                        stopped,
                    );
                    sources.push(source.with_refused_answer(&error));
                }
            }
        }
        (records, sources)
    }
}

enum ReadAuthority {
    Native { qualified: bool, qualification_error: Option<SourceFailure> },
    Collector,
}

pub async fn read_selected<R: SqlServerSession>(reader: &mut R, edition: i64, limit: usize) -> Result<SelectedRead> {
    let mut parts = Vec::new();
    let mut remaining = limit.min(MAX_REPLICAS);
    for selection in selections(edition)? {
        if remaining == 0 {
            return Err(CollectionStop::RowLimit.error());
        }
        let read = read_for_scope(reader, edition, *selection, remaining, false).await;
        let (part, _) = Part::of_family(*selection, read)?;
        if let Part::Observed { facts, .. } = &part {
            remaining -= facts.len();
        }
        parts.push(part);
    }
    Ok(SelectedRead { parts })
}

fn selections(edition: i64) -> Result<&'static [Selection]> {
    match edition {
        crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE => Ok(&[Selection::GeoLinks]),
        crate::platform::ENGINE_EDITION_MANAGED_INSTANCE => Ok(&[Selection::AvailabilityGroup, Selection::GeoLinks]),
        edition if crate::platform::BOXED_EDITIONS.contains(&edition) => Ok(&[Selection::AvailabilityGroup]),
        _ => Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported"))),
    }
}

/// Why replicas or their values can be missing.
fn why_partial(selection: Selection, facts: &[OwnedSample]) -> Option<WhyPartial> {
    match selection {
        Selection::Hyperscale | Selection::AzureLocalState => Some(WhyPartial::OneReplica),
        Selection::GeoLinks => (!facts.iter().all(OwnedSample::direction_observed)).then_some(WhyPartial::LeftOut),
        Selection::AvailabilityGroup if facts.is_empty() => None,
        Selection::AvailabilityGroup => {
            // Secondary-side visibility is local, not a complete partner inventory. Even a primary cannot
            // establish catalog completeness where replica names/modes or local role are unavailable.
            let is_told_by_the_primary = facts.iter().any(|fact| {
                matches!(fact, OwnedSample::Availability(row)
                    if row.is_local == Some(true) && row.progress.is_primary == Some(true))
            });
            let has_every_value = facts.iter().all(|fact| {
                matches!(fact, OwnedSample::Availability(row)
                    if row.is_local.is_some() && row.progress.is_primary.is_some()
                        && row.native_name.is_some() && row.progress.mode.is_some() && row.progress.state.is_some()
                        && row.group.as_ref().is_some_and(|context| context.catalog_observed && context.state_observed)
                        && row.replica.as_ref().is_some_and(|context| context.catalog_observed && context.state_observed))
            });
            if is_told_by_the_primary {
                (!has_every_value).then_some(WhyPartial::LeftOut)
            } else {
                Some(WhyPartial::OneReplica)
            }
        }
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod read_tests;
