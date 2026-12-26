//! Preserve the receipts for a check's named queries, as many as one saved finding may hold. A single
//! measured contribution cannot supply the SQL of a finding about several queries.
use super::{OriginalProjection, invalid};
use culprit_model::{FindingId, Profile, derived_diagnosis::DerivedGuidance};
use culprit_model::{
    NativeQueryIdentity, Result,
    cause::CauseIdentity,
    finding::{FindingCause, FindingFacts, QueryRef},
    locate_error,
    plan::deadlock::DeadlockGroup,
    serialization::json_size,
    workload::family::{FamilyMember, StatementFamily},
};
use culprit_protocol::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef, RetainedRecord,
    derived_diagnosis::{DefinedQuery, MAX_DERIVED_RECORD_BYTES, MAX_DERIVED_REFERENCES},
    saved_scan::StatementRow,
};
use culprit_protocol::{
    IncidentDatabaseSelector,
    derived_diagnosis::{DerivedCase, DerivedDiagnosisDescription, DerivedFinding, RecordedFinding},
};
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;

pub struct FindingEvidence {
    /// The text of the statement that the finding is about, if it is about one.
    pub text: Option<DefinedQuery>,
    /// The row that says most about it.
    pub measured: Option<DiagnosticEvidenceRef>,
    pub links: FindingLinks,
}

impl FindingEvidence {
    pub(super) fn collect(
        queries: &[QueryRef],
        sole: impl FnOnce(&QueryRef) -> Result<Option<DefinedQuery>>,
        links: FindingLinks,
    ) -> Result<Self> {
        let text = if let [single] = queries { sole(single)? } else { None };
        Ok(Self { text, ..Self::of_rows(links) })
    }

    /// Gives it the text of the costliest query of the statement whose text was read. If they are known to be one
    /// statement, all have the same.
    pub(super) fn name<'q>(
        &mut self,
        statement: &StatementFamily,
        definitions: impl Iterator<Item = &'q DefinedQuery> + Clone,
    ) {
        let of = |member: &FamilyMember| {
            let mut own = definitions.clone().filter(|definition| definition.identity == member.query);
            own.find(|definition| definition.sql.is_available())
        };
        if let Some(text) = statement.members.iter().find_map(of) {
            self.text = Some(text.clone());
        }
    }

    pub fn of_rows(links: FindingLinks) -> Self {
        Self { text: None, measured: links.ranked.first().map(|(_, link)| link.clone()), links }
    }
}

/// The rows that a finding rests on. A saved finding holds at most [`MAX_DERIVED_REFERENCES`] of them. The ones
/// that say most about it come first and the others are counted. Equal candidates always give equal links, because
/// the links are part of the saved finding.
#[derive(Debug, Default, PartialEq)]
pub struct FindingLinks {
    /// The most important row first, each with its place in the list that a reader sees.
    ranked: Vec<(usize, DiagnosticEvidenceRef)>,
    unlinked: usize,
}

impl FindingLinks {
    /// Link the candidates with the lowest rank. A reader sees them in their own order.
    pub(super) fn choose<Candidate: Ord, Rank: Ord>(
        candidates: BTreeMap<Candidate, Rank>,
        link: impl Fn(Candidate) -> Result<DiagnosticEvidenceRef>,
    ) -> Result<Self> {
        let mut ranked = candidates.into_iter().enumerate().collect::<Vec<_>>();
        ranked.sort_by(|(_, (_, left)), (_, (_, right))| left.cmp(right));
        let unlinked = ranked.len().saturating_sub(MAX_DERIVED_REFERENCES);
        ranked.truncate(MAX_DERIVED_REFERENCES);
        let link = |(place, (candidate, _))| Ok((place, link(candidate)?));
        Ok(Self { ranked: ranked.into_iter().map(link).collect::<Result<_>>()?, unlinked })
    }

    /// Link the first of these rows. The caller names the most important ones first.
    pub fn first(references: impl IntoIterator<Item = Result<DiagnosticEvidenceRef>>) -> Result<Self> {
        let mut links = Self::default();
        let mut seen = BTreeSet::new();
        for reference in references {
            let reference = reference?;
            if !seen.insert(reference.key()?) {
                continue;
            }
            if links.ranked.len() < MAX_DERIVED_REFERENCES {
                links.ranked.push((links.ranked.len(), reference));
            } else {
                links.unlinked += 1;
            }
        }
        Ok(links)
    }

    /// The rows that name the finding's objects are linked before all others. A reader still sees them last.
    pub(super) fn with_objects(self, objects: Self) -> Self {
        let measured = self.ranked.iter().map(|(place, _)| place + 1).max().unwrap_or(0);
        let mut ranked = objects.ranked.into_iter().map(|(place, link)| (measured + place, link)).collect::<Vec<_>>();
        ranked.extend(self.ranked);
        let without_room = ranked.len().saturating_sub(MAX_DERIVED_REFERENCES);
        ranked.truncate(MAX_DERIVED_REFERENCES);
        Self { ranked, unlinked: self.unlinked + objects.unlinked + without_room }
    }

    /// Keep the most important links that fit into so many bytes of JSON.
    fn fit(&mut self, mut bytes: usize) {
        let links = self.ranked.len();
        let fitting = self.ranked.iter().take_while(|(_, link)| {
            // Each link brings its comma.
            let left = json_size(link, bytes).ok().and_then(|size| bytes.checked_sub(size + 1));
            bytes = left.unwrap_or(0);
            left.is_some()
        });
        let fitting = fitting.count();
        self.ranked.truncate(fitting);
        self.unlinked += links - fitting;
    }

    /// The links in the order of the reader, and the number of rows that have none.
    pub fn finish(mut self) -> (Vec<DiagnosticEvidenceRef>, Option<NonZeroU32>) {
        self.ranked.sort_unstable_by_key(|(place, _)| *place);
        let unlinked = NonZeroU32::new(self.unlinked.try_into().unwrap_or(u32::MAX));
        (self.ranked.into_iter().map(|(_, link)| link).collect(), unlinked)
    }
}

/// Preserve input order across reports and populations. Two findings with
/// the same identity must agree both before disclosure and after attaching
/// their original evidence. Redaction alone cannot establish equivalence.
pub struct FindingRows<'a, F> {
    description: &'a DerivedDiagnosisDescription,
    database: Option<IncidentDatabaseSelector>,
    profile: &'a Profile,
    identities: BTreeMap<FindingId, (F, usize)>,
    rows: Vec<DerivedFinding<F>>,
}

impl<'a, F: RecordedFinding + Clone> FindingRows<'a, F> {
    pub fn new(
        description: &'a DerivedDiagnosisDescription,
        database: Option<IncidentDatabaseSelector>,
        profile: &'a Profile,
    ) -> Self {
        Self { description, database, profile, identities: BTreeMap::new(), rows: Vec::new() }
    }

    /// `case` says which statement or setting it is. The rows are linked as far as there is room for them.
    pub fn admit(
        &mut self,
        original: &F,
        identity: CauseIdentity,
        finding: F,
        case: DerivedCase,
        mut links: FindingLinks,
    ) -> Result<()> {
        if finding.id != original.id || finding.check != original.check {
            return Err(locate_error!(invalid()));
        }
        let mut projected = DerivedFinding {
            analysis_id: self.description.analysis_id.clone(),
            database: self.database.clone(),
            display: self.description.display.clone(),
            advice_engine: None,
            identity,
            finding,
            inputs: vec![],
            unlinked_inputs: Some(NonZeroU32::MAX),
            case,
            guidance: DerivedGuidance::HistoricalRequiresFreshVerification,
        };
        projected.project_links(self.profile);
        // A long statement leaves less room. Without its links the finding is still worth more than no answer.
        if let Ok(size) = json_size(&projected, MAX_DERIVED_RECORD_BYTES) {
            links.fit(MAX_DERIVED_RECORD_BYTES - size);
        }
        (projected.inputs, projected.unlinked_inputs) = links.finish();
        if let Some((previous, position)) = self.identities.get(&original.id) {
            if previous != original || self.rows[*position] != projected {
                return Err(locate_error!(invalid()));
            }
            return Ok(());
        }
        self.identities.insert(original.id.clone(), (original.clone(), self.rows.len()));
        self.rows.push(projected);
        Ok(())
    }

    pub fn finish(self) -> Vec<DerivedFinding<F>> {
        self.rows
    }
}

/// Native projections record where a measured input came from before native reports
/// reorder or omit rows. Additional object-specific links use the same original positions.
pub struct OperationalEvidence {
    capture: DiagnosticCaptureRef,
    measured: Vec<(FindingCause, usize)>,
    named: Vec<(String, usize)>,
    judged: Vec<(&'static str, usize)>,
    groups: BTreeMap<DeadlockGroup, Vec<usize>>,
    statements: Vec<StatementRow>,
}

impl OperationalEvidence {
    pub fn bind<D: RetainedRecord>(original: &OriginalProjection<'_, D>) -> Self {
        Self {
            capture: original.original().clone(),
            measured: Vec::new(),
            named: Vec::new(),
            judged: Vec::new(),
            groups: BTreeMap::new(),
            statements: Vec::new(),
        }
    }

    pub fn record(&mut self, cause: FindingCause, position: usize) {
        self.measured.push((cause, position));
    }

    /// The row says something about a subject that findings name.
    pub fn record_subject(&mut self, name: String, position: usize) {
        self.named.push((name, position));
    }

    pub fn rows_about<'a>(&'a self, name: &'a str) -> impl Iterator<Item = usize> + 'a {
        self.named.iter().filter(move |(subject, _)| subject == name).map(|&(_, position)| position)
    }

    /// Every finding of this check rests on the row, whatever it is about.
    pub fn record_check(&mut self, check: &'static str, position: usize) {
        self.judged.push((check, position));
    }

    pub fn rows_judged_by<'a>(&'a self, check: &'a str) -> impl Iterator<Item = usize> + 'a {
        self.judged.iter().filter(move |(judge, _)| *judge == check).map(|&(_, position)| position)
    }

    pub fn record_statements(&mut self, rows: Vec<StatementRow>) {
        self.statements.extend(rows);
    }

    /// The text of the statement that a finding is about, from the row that counted its runs. `None` for a finding about
    /// several statements.
    pub fn text_of<D: RetainedRecord>(
        &self,
        original: &OriginalProjection<'_, D>,
        queries: &[QueryRef],
    ) -> Result<Option<DefinedQuery>> {
        let [query] = queries else { return Ok(None) };
        let Some(statement) = self.statements.iter().find(|statement| statement.id == query.id) else {
            return Ok(None);
        };
        Ok(Some(DefinedQuery {
            identity: statement.identity.clone(),
            reference: original.reference(statement.row)?,
            sql: statement.sql.clone(),
        }))
    }

    pub(super) fn record_graph(&mut self, group: DeadlockGroup, position: usize) {
        self.groups.entry(group).or_default().push(position);
    }

    pub fn references<D: RetainedRecord>(
        &self,
        original: &OriginalProjection<'_, D>,
        facts: &FindingFacts,
        additional: impl IntoIterator<Item = usize>,
    ) -> Result<FindingLinks> {
        if original.original() != &self.capture {
            return Err(locate_error!(invalid()));
        }
        let measured =
            self.measured.iter().filter_map(|&(role, position)| (facts.cause == Some(role)).then_some(position));
        let graphs = facts.deadlock_group().and_then(|group| self.groups.get(group)).into_iter().flatten().copied();
        let selected = measured.chain(graphs).chain(additional).map(|position| {
            let row = original.records().get(position).ok_or_else(|| locate_error!(invalid()))?;
            let stream = row.row().record.stream();
            let input = original
                .selected_streams()
                .position(|selected| selected == stream)
                .ok_or_else(|| locate_error!(invalid()))?;
            Ok(((input, row.row_ordinal(), position), ()))
        });
        // The declared input order, then native row order within each input. A delivery position selects the receipt
        // but cannot rank it.
        FindingLinks::choose(selected.collect::<Result<_>>()?, |(_, _, position)| original.reference(position))
    }
}

/// A guarded statement counter was joined to a definition from a distinct original.
/// The measurement, definition, prior point and baseline stay in that order.
#[derive(Default)]
pub struct StatementEvidence {
    entries: BTreeMap<String, (DefinedQuery, Vec<DiagnosticEvidenceRef>)>,
}

impl StatementEvidence {
    pub(super) fn record(
        &mut self,
        id: String,
        query: DefinedQuery,
        measurement: DiagnosticEvidenceRef,
        preceding: Option<DiagnosticEvidenceRef>,
    ) -> Result<()> {
        let inputs = [Some(measurement), Some(query.reference.clone()), preceding].into_iter().flatten().collect();
        if self.entries.insert(id, (query, inputs)).is_some() {
            return Err(locate_error!(invalid()));
        }
        Ok(())
    }

    /// The plan of a query comes after what was measured.
    pub fn add_plan(&mut self, id: &str, plan: DiagnosticEvidenceRef) -> Result<()> {
        let (_, inputs) = self.entries.get_mut(id).ok_or_else(|| locate_error!(invalid()))?;
        inputs.push(plan);
        Ok(())
    }

    /// The row with the text of a query.
    pub fn definition(&self, query: &NativeQueryIdentity) -> Option<&DiagnosticEvidenceRef> {
        self.entries.values().find(|(known, _)| known.identity == *query).map(|(known, _)| &known.reference)
    }

    pub fn finding(&self, queries: &[QueryRef], statement: Option<&StatementFamily>) -> Result<FindingEvidence> {
        let matched = queries.iter().filter_map(|query| self.entries.get(&query.id)).collect::<Vec<_>>();
        let mut found = FindingEvidence::collect(
            queries,
            |single| Ok(self.entries.get(&single.id).map(|(query, _)| query.clone())),
            FindingLinks::first(matched.iter().flat_map(|(_, inputs)| inputs.iter().cloned().map(Ok)))?,
        )?;
        if let Some(statement) = statement {
            found.name(statement, matched.iter().map(|(query, _)| query));
        }
        Ok(found)
    }
}

#[cfg(test)]
mod tests;
