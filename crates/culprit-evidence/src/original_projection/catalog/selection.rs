//! A competing original can change the result even when a tie leaves no selected head.
//! Authenticate every eligible candidate before the ranking is allowed to supply context.
use super::{
    CatalogRow, CatalogSource,
    history::CatalogHistory,
    pair::{Candidates, SelectedPair},
    qualify,
    subjects::{Subjects, objects_in, rows_of_gone_tables},
};
use crate::{
    analytical::evidence::EvidenceDomain,
    original_projection::{
        OriginalProjection, SelectedOriginals, admit_records_in, invalid,
        references::verified_range,
        settings::{projection::SettingSource, recorded::RecordedSettings},
        state::{SnapshotEnvelope, SnapshotRow, complete_catalog},
        validate_native_records,
    },
};
use culprit_model::{Result, Roster, derived_diagnosis::DerivedContextIssue as Issue, locate_error};
use culprit_protocol::{
    CatalogHeads, DatasetFields, RetainedRecord, StateSnapshotDescription,
    derived_diagnosis::JUDGED_INPUT,
    saved_catalog::{CatalogFamily, ChangedRows},
    settings::SettingObservation,
    synthesis_catalog::{CatalogPolicy, CatalogRole, SavedNumbers, SavedObject},
};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
};

pub(super) type Original<'a, Row> = &'a OriginalProjection<'a, Row>;

struct Candidate<'a, Row: RetainedRecord, Dataset> {
    input: usize,
    original: Original<'a, Row>,
    header: &'a StateSnapshotDescription<Dataset>,
}

pub struct ReplayCatalog<'a, Row: RetainedRecord> {
    pub selection: CatalogSelection<'a, Row>,
    pub settings: SelectedPair<'a, Row>,
    pub history: Option<CatalogHistory<'a, Row>>,
    pub primary_settings: Option<RecordedSettings<'a, Row>>,
}

pub struct CatalogInputs<'a, D: EvidenceDomain> {
    primary: Original<'a, D::Row>,
    originals: &'a [Original<'a, D::Row>],
    role: CatalogRole,
}

impl<'a, D: EvidenceDomain> CatalogInputs<'a, D>
where
    D::Source: CatalogSource,
    D::Row: CatalogRow,
{
    pub fn companions(primary: Original<'a, D::Row>, originals: &'a [Original<'a, D::Row>]) -> Self {
        Self { primary, originals, role: CatalogRole::Companion }
    }

    /// Check the entire supplied catalog population before looking up installed engines.
    /// Non-catalog captures are outside this analysis, even when present in the same batch.
    pub fn standalone(primary: Original<'a, D::Row>, originals: &'a [Original<'a, D::Row>]) -> Result<Self> {
        let header = primary.source().catalog_snapshot().ok_or_else(|| locate_error!(invalid()))?;
        if originals.get(usize::from(JUDGED_INPUT)).is_some_and(|head| head.original() != primary.original()) {
            return Err(locate_error!(invalid()));
        }
        let inputs = Self { primary, originals, role: CatalogRole::Primary };
        let requested = Candidate { input: JUDGED_INPUT.into(), original: primary, header };
        for candidate in std::iter::once(requested).chain(inputs.candidates()) {
            let source = candidate.original.source();
            let scope = source.catalog_scope().ok_or_else(|| locate_error!(invalid()))?;
            if !source.target().is_valid()
                || source.target().database().is_none()
                || (candidate.input == usize::from(JUDGED_INPUT) && !scope.partition.places_database(source.target()))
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

    /// A catalog may supply context for many diagnoses. Only its own publication emits its changes.
    fn history(&self, policy: &CatalogPolicy) -> Result<Option<CatalogHistory<'a, D::Row>>> {
        if !matches!(self.role, CatalogRole::Primary) {
            return Ok(None);
        }
        let source = self.primary.source();
        let header = source.catalog_snapshot().ok_or_else(|| locate_error!(invalid()))?;
        let Some(family) = CatalogFamily::of(&header.dataset) else { return Ok(None) };
        let mut candidates = Candidates::new(self.primary.collected_from())?;
        candidates.consider(JUDGED_INPUT.into(), self.primary, header, qualify(policy, source, source))?;
        for entry in self.candidates().filter(|entry| entry.header.dataset == header.dataset) {
            let scope = qualify(policy, source, entry.original.source());
            candidates.consider(entry.input, entry.original, entry.header, scope)?;
        }
        Ok(Some(CatalogHistory { family, selected: candidates.finish()? }))
    }

    /// A replay interprets catalog coverage and changes from the very same originals.
    pub fn replay(
        originals: &SelectedOriginals<'a, D::Row>,
        policy: CatalogPolicy,
        roster: &Roster,
    ) -> Result<ReplayCatalog<'a, D::Row>>
    where
        D::Source: SettingSource,
        SettingObservation: SnapshotRow<D::Row>,
    {
        let primary = originals.primary();
        let inputs = if primary.source().supports_standalone_catalog() {
            Self::standalone(primary, originals.all())?
        } else {
            Self::companions(primary, originals.all())
        };
        let mut settings = Candidates::new(primary.collected_from())?;
        let mut primary_settings = None;
        if let Some(header) = primary.source().snapshot().filter(|header| header.dataset == DatasetFields::Settings) {
            if primary.source().has_settings_acquisition() {
                primary_settings = Some(RecordedSettings::read::<D>(primary)?);
            } else {
                Self::authenticate(primary)?;
            }
            settings.consider(
                JUDGED_INPUT.into(),
                primary,
                header,
                qualify(&policy, primary.source(), primary.source()),
            )?;
        }
        let history = inputs.history(&policy)?;
        let selection = inputs.rank(policy, roster, Some(&mut settings))?;
        Ok(ReplayCatalog { selection, history, settings: settings.finish()?, primary_settings })
    }

    pub fn select(self, policy: CatalogPolicy, roster: &Roster) -> Result<CatalogSelection<'a, D::Row>> {
        self.rank(policy, roster, None)
    }

    fn rank(
        self,
        policy: CatalogPolicy,
        roster: &Roster,
        mut settings: Option<&mut Candidates<'a, D::Row>>,
    ) -> Result<CatalogSelection<'a, D::Row>> {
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
            let scope = qualify(&policy, self.primary.source(), source);
            let eligible =
                heads.consider(original, header.dataset, input, original.collected_until(), scope.is_some())?;
            if eligible && matches!(self.role, CatalogRole::Companion) {
                Self::authenticate(original)?;
            }
            if header.dataset == DatasetFields::Settings
                && let Some(changes) = &mut settings
            {
                changes.consider(input, original, header, scope)?;
            }
        }
        let (mut heads, issues) = heads.finish();
        // Native index definitions can refer to the column context. Bind them last,
        // retaining the original input numbers for all projected references.
        heads.sort_by_key(|head| (head.dataset == DatasetFields::Indexes, head.input));
        let mut selected = CatalogSelection {
            primary: self.primary,
            role: self.role,
            originals: Vec::new(),
            incomplete: Vec::new(),
            issues,
            gone: BTreeMap::new(),
            left_out: BTreeMap::new(),
        };
        for head in heads {
            let original = head.original;
            admit_records_in(original.source(), original.records().iter().map(|row| row.row()), roster)?;
            let sources = original.source().snapshot().map_or(&[][..], |header| header.sources.as_slice());
            match rows_of_gone_tables(sources, objects_in(original), policy.listed_table) {
                Some(gone) if complete_catalog(original) => {
                    selected.gone.insert(head.input, gone);
                    selected.originals.push((head.input, original));
                }
                _ => {
                    selected.incomplete.push(original);
                    selected.partial();
                }
            }
        }
        if let Some(numbers) = policy.numbers {
            selected.keep_one_subject(numbers);
        }
        Ok(selected)
    }
}

/// Native owners can withdraw an incomplete population or a mismatched set of relations.
/// They cannot replace an original or grant completeness to a missing head.
pub struct CatalogSelection<'a, Row: RetainedRecord> {
    primary: Original<'a, Row>,
    role: CatalogRole,
    originals: Vec<(u16, Original<'a, Row>)>,
    /// The newest capture of a catalog that doesn't have all of it. No check gets its rows.
    incomplete: Vec<Original<'a, Row>>,
    issues: Vec<Issue>,
    /// In each original, the rows about tables that were gone when its read ended. Without them the list is still whole.
    gone: BTreeMap<u16, BTreeSet<usize>>,
    /// In each original, the rows about tables that are not the same ones in all captures.
    left_out: BTreeMap<u16, BTreeSet<usize>>,
}

impl<'a, Row: RetainedRecord> CatalogSelection<'a, Row>
where
    Row::Source: CatalogSource,
{
    pub fn primary(&self) -> Original<'a, Row> {
        self.primary
    }

    pub fn role(&self) -> CatalogRole {
        self.role
    }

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

    /// The engine found these rows in its own facts, by their positions in each of the `originals`.
    pub fn leave_out_changed(&mut self, rows: impl IntoIterator<Item = (u16, ChangedRows)>) {
        for (input, ChangedRows { changed, gone }) in rows {
            self.gone.entry(input).or_default().extend(gone);
            self.leave_out([(input, changed)]);
        }
    }

    /// Nothing is said about these rows, and the others stay.
    fn leave_out(&mut self, rows: impl IntoIterator<Item = (u16, BTreeSet<usize>)>) {
        for (input, rows) in rows.into_iter().filter(|(_, rows)| !rows.is_empty()) {
            self.left_out.entry(input).or_default().extend(rows);
            self.changed_subject();
        }
    }

    /// The captures are about different databases.
    pub fn withhold_catalogs(&mut self) {
        self.originals.retain(|(_, original)| {
            original.source().snapshot().is_some_and(|header| header.dataset == DatasetFields::Settings)
        });
        self.changed_subject();
    }

    fn changed_subject(&mut self) {
        if !self.issues.contains(&Issue::ChangedCatalogSubject) {
            self.issues.push(Issue::ChangedCatalogSubject);
        }
    }

    pub fn into_parts(self) -> SelectedCatalogs<'a, Row> {
        let Self { originals, incomplete, issues, mut gone, mut left_out, .. } = self;
        let selected = |(input, original)| SelectedCatalog {
            input,
            original,
            gone: gone.remove(&input).unwrap_or_default(),
            left_out: left_out.remove(&input).unwrap_or_default(),
        };
        SelectedCatalogs { originals: originals.into_iter().map(selected).collect(), incomplete, issues }
    }
}

impl<'a, Row: RetainedRecord + CatalogRow> CatalogSelection<'a, Row>
where
    Row::Source: CatalogSource,
{
    /// The names stay the same when a database or a table is dropped and created again. The primary says which database it
    /// is, or else the newest capture. One table that was created again costs the others nothing.
    fn keep_one_subject(&mut self, read: fn(SavedObject<'a>) -> SavedNumbers<'a>) {
        let primary = self.primary;
        let (originals, gone) = (&self.originals, &self.gone);
        let numbers_in = |original: Original<'a, Row>| {
            let input = originals.iter().find(|(_, selected)| selected.capture() == original.capture());
            let gone = input.and_then(|(input, _)| gone.get(input));
            let is_gone = move |at: &usize| gone.is_some_and(|gone| gone.contains(at));
            objects_in(original).filter(move |(at, _)| !is_gone(at)).map(move |(_, row)| read(row))
        };
        let mut subjects = Subjects::default();
        subjects.is_of_this_database(numbers_in(primary));
        let ended = |original: Original<'a, Row>| culprit_model::parse_utc_instant(original.collected_until()).ok();
        let mut newest_first = self.originals.iter().map(|(_, original)| *original).collect::<Vec<_>>();
        newest_first.sort_by_key(|original| Reverse(ended(original)));
        let mut others = Vec::new();
        for original in newest_first {
            if original.capture() == primary.capture() || subjects.is_of_this_database(numbers_in(original)) {
                match original.source().catalog_snapshot().map(|header| header.dataset) {
                    Some(DatasetFields::Columns) => subjects.add_columns(numbers_in(original)),
                    Some(DatasetFields::Indexes) => subjects.add_indexes(numbers_in(original)),
                    _ => subjects.add_tables(numbers_in(original)),
                }
            } else {
                others.push(original.capture());
            }
        }
        let changed = subjects.changed();
        if !others.is_empty() {
            self.originals.retain(|(_, original)| !others.contains(&original.capture()));
            self.changed_subject();
        }
        if !changed.is_empty() {
            self.changed_subject();
            let rows_of = |original: Original<'a, Row>| {
                objects_in(original).filter(|(_, row)| changed.has(read(*row))).map(|(position, _)| position).collect()
            };
            let rows = self.originals.iter().map(|(input, original)| (*input, rows_of(original))).collect::<Vec<_>>();
            self.leave_out(rows);
        }
    }
}

pub struct SelectedCatalogs<'a, Row: RetainedRecord> {
    pub originals: Vec<SelectedCatalog<'a, Row>>,
    pub incomplete: Vec<Original<'a, Row>>,
    pub issues: Vec<Issue>,
}

/// A capture without its rows about tables that were gone when it ended, and about anything that was changed before the next
/// capture.
pub struct SelectedCatalog<'a, Row: RetainedRecord> {
    pub input: u16,
    pub original: Original<'a, Row>,
    gone: BTreeSet<usize>,
    left_out: BTreeSet<usize>,
}

impl<'a, Row: RetainedRecord> SelectedCatalog<'a, Row> {
    #[cfg(test)]
    pub(super) fn whole(input: u16, original: Original<'a, Row>) -> Self {
        Self { input, original, gone: BTreeSet::new(), left_out: BTreeSet::new() }
    }

    /// The positions of the rows that are kept, in the order of the capture.
    pub fn kept(&self) -> impl Iterator<Item = usize> {
        let is_kept = |position: &usize| !self.gone.contains(position) && !self.left_out.contains(position);
        (0..self.original.records().len()).filter(is_kept)
    }

    /// If not, a list that seems to be empty can be about what was left out.
    pub fn is_whole(&self) -> bool {
        self.left_out.is_empty()
    }
}

#[cfg(test)]
mod tests;
