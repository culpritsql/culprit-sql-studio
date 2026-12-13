//! A competing original can change the result even when a tie leaves no selected head.
//! Authenticate every eligible candidate before the ranking is allowed to supply context.
use super::{CatalogPolicy, CatalogSource};
use crate::{
    analytical::evidence::EvidenceDomain,
    original_projection::{
        ExportProjection, OriginalProjection, admit_records_in, invalid,
        references::verified_range,
        state::{SnapshotEnvelope, complete_catalog},
        validate_native_records,
    },
};
use culprit_model::{Result, Roster, derived_diagnosis::DerivedContextIssue as Issue, locate_error};
use culprit_protocol::{
    CatalogHeads, DatasetFields, RetainedRecord, StateSnapshotDescription, synthesis_catalog::CatalogRole,
};

type Original<'a, Row> = &'a dyn OriginalProjection<ExportProjection<Row>>;

struct Candidate<'a, Row: RetainedRecord, Dataset> {
    input: usize,
    original: Original<'a, Row>,
    header: &'a StateSnapshotDescription<Dataset>,
}

pub struct CatalogInputs<'a, D: EvidenceDomain> {
    primary: Original<'a, D::Row>,
    originals: &'a [Original<'a, D::Row>],
    role: CatalogRole,
}

impl<'a, D: EvidenceDomain> CatalogInputs<'a, D>
where
    D::Source: CatalogSource,
{
    pub fn companions(primary: Original<'a, D::Row>, originals: &'a [Original<'a, D::Row>]) -> Self {
        Self { primary, originals, role: CatalogRole::Companion }
    }

    /// Check the entire supplied catalog population before looking up installed engines.
    /// Non-catalog captures are outside this analysis, even when present in the same batch.
    pub fn standalone(primary: Original<'a, D::Row>, originals: &'a [Original<'a, D::Row>]) -> Result<Self> {
        let header = primary.source().catalog_snapshot().ok_or_else(|| locate_error!(invalid()))?;
        if originals.first().is_some_and(|head| head.original() != primary.original()) {
            return Err(locate_error!(invalid()));
        }
        let inputs = Self { primary, originals, role: CatalogRole::Primary };
        let requested = Candidate { input: 0, original: primary, header };
        for candidate in std::iter::once(requested).chain(inputs.candidates()) {
            let source = candidate.original.source();
            let scope = source.catalog_scope().ok_or_else(|| locate_error!(invalid()))?;
            if !source.target().is_valid()
                || source.target().database().is_none()
                || (candidate.input == 0 && !scope.partition.is_qualified())
                || !candidate.header.is_valid()
                || candidate.original.records().len() > candidate.header.records as usize
            {
                return Err(locate_error!(invalid()));
            }
            Self::authenticate(candidate.original)?;
        }
        Ok(inputs)
    }

    fn authenticate(original: Original<'a, D::Row>) -> Result<()> {
        validate_native_records(original.source(), original.records().iter().map(|row| row.row()))?;
        verified_range::<D>(original)?;
        Ok(())
    }

    fn candidates(&self) -> impl Iterator<Item = Candidate<'a, D::Row, <D::Source as SnapshotEnvelope>::Dataset>> + '_ {
        self.originals
            .iter()
            .copied()
            .enumerate()
            .filter(|(_, candidate)| candidate.capture() != self.primary.capture())
            .filter_map(|(input, original)| {
                let header = original.source().catalog_snapshot()?;
                Some(Candidate { input, original, header })
            })
    }

    pub fn select(self, policy: CatalogPolicy, roster: &Roster) -> Result<CatalogSelection<'a, D::Row>> {
        let mut heads = match self.role {
            CatalogRole::Primary => {
                let header = self.primary.source().catalog_snapshot().ok_or_else(|| locate_error!(invalid()))?;
                roster.admit_value(self.primary.source())?;
                CatalogHeads::with_primary(self.primary, header.dataset, self.primary.collected_until())?
            }
            CatalogRole::Companion => CatalogHeads::as_of(self.primary.collected_from())?,
        };
        for Candidate { input, original, header } in self.candidates() {
            let source = original.source();
            if matches!(self.role, CatalogRole::Primary) {
                roster.admit_value(source)?;
            }
            let eligible = heads.consider(
                original,
                header.dataset,
                input,
                original.collected_until(),
                policy.qualify(self.primary.source(), source).is_some(),
            )?;
            if eligible && matches!(self.role, CatalogRole::Companion) {
                Self::authenticate(original)?;
            }
        }
        let (mut heads, issues) = heads.finish();
        // Native index definitions can refer to the column context. Bind them last,
        // retaining the original input numbers for all projected references.
        heads.sort_by_key(|head| (head.dataset == DatasetFields::Indexes, head.input));
        let mut selected = CatalogSelection { originals: Vec::new(), issues };
        for head in heads {
            let original = head.original;
            admit_records_in(original.source(), original.records().iter().map(|row| row.row()), roster)?;
            if complete_catalog(original) {
                selected.originals.push((head.input, original));
            } else {
                selected.partial();
            }
        }
        Ok(selected)
    }
}

/// Native owners can withdraw an incomplete population or a mismatched set of relations.
/// They cannot replace an original or grant completeness to a missing head.
pub struct CatalogSelection<'a, Row: RetainedRecord> {
    originals: Vec<(u16, Original<'a, Row>)>,
    issues: Vec<Issue>,
}

impl<'a, Row: RetainedRecord> CatalogSelection<'a, Row>
where
    Row::Source: CatalogSource,
{
    pub fn originals(&self) -> &[(u16, Original<'a, Row>)] {
        &self.originals
    }

    fn partial(&mut self) {
        if !self.issues.contains(&Issue::PartialCatalog) {
            self.issues.push(Issue::PartialCatalog);
        }
    }

    pub fn require_complete_partitions(&mut self, complete: impl FnOnce(Original<'a, Row>) -> bool) {
        let Some(position) = self.originals.iter().position(|(_, original)| {
            original.source().snapshot().is_some_and(|header| header.dataset == DatasetFields::Partitions)
        }) else {
            return;
        };
        if !complete(self.originals[position].1) {
            self.originals.remove(position);
            self.partial();
        }
    }

    pub fn withhold_changed_relations(&mut self) {
        self.originals.retain(|(_, original)| {
            original.source().snapshot().is_some_and(|header| header.dataset == DatasetFields::Settings)
        });
        self.issues.push(Issue::ChangedCatalogSubject);
    }

    pub fn into_parts(self) -> (Vec<(u16, Original<'a, Row>)>, Vec<Issue>) {
        (self.originals, self.issues)
    }
}
