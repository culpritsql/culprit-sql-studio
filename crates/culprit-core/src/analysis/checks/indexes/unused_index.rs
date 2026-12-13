//! Compose the portable usage diagnosis and the owner's invalid-index contribution in one slot.
use super::diagnosis::{catalog_contribution, index_subject_key, search_rows, usage};
use super::{
    Capability, Category, CheckInfo, Finding, IndexStat, Snapshot, counter_days_for_rate, disabled_leading_index,
    redundant_indexes_in, scan_groups_in, t,
};
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::{Check as PortableCheck, CheckDecl, Contributed, Scan};
use culprit_checks::indexes::{CatalogCheck, CatalogRule, catalog, unused::unread_subject_key};
use culprit_postgres_knowledge::family::invalid_index::{InvalidIndexCheck, InvalidIndexFacts, invalid_subject_key};

const ID: &str = "unused-index";

fn declaration() -> CheckDecl {
    CatalogRule::Unused.declaration(culprit_model::CheckId::parse(ID).expect("declared check ID"))
}

pub fn unused_index_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    let crate::CheckEngines::Admitted(roster) = engines;
    let declaration = declaration();
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.unused_index.info.title"),
        category: Category::Indexes,
        engines: roster.engines().filter(|owner| declaration.applies(*owner)).map(|owner| owner.id()).collect(),
        requires: vec![Capability::IndexUsage],
        description: t!("check.unused_index.info.description"),
    }
}

check!(
    UnusedIndexCheck: unused_index_info,
    kit = run,
    evidence = &[Evidence::IndexCatalog, Evidence::IndexHistory],
);

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    let check = bind_unused(source, scan.base())?;
    Ok(culprit_checks::analyze(scan, source.roster(), &[&check])?.into_iter().map(Finding::from).collect())
}

pub(crate) struct UnusedCheck<'a> {
    portable: CatalogCheck<'a>,
    invalid: Option<InvalidIndexCheck<'a>>,
}

impl PortableCheck for UnusedCheck<'_> {
    fn declaration(&self) -> &CheckDecl {
        self.portable.declaration()
    }
    fn run(&self, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<culprit_check_kit::Finding>> {
        let mut findings = self.portable.run(scan)?;
        if let Some(invalid) = &self.invalid {
            findings.extend(invalid.run(scan)?);
        }
        Ok(findings)
    }
}

pub(crate) fn bind_unused<'a>(
    source: crate::ResolvedSnapshot<'a>,
    base: &'a culprit_model::SnapshotBase,
) -> culprit_model::error::Result<UnusedCheck<'a>> {
    let snapshot = source.wire();
    let access = culprit_model::engine_access::EngineAccess::admitted(source.engine());
    let profile = access.profile();
    let facts = catalog_contribution(source)?;
    let invalid = if profile.check_support().index_usage_or_filtered
        && profile
            .server_policy(&snapshot.server)
            .is_ok_and(|policy| profile.inactive_index_state(policy) == culprit_model::IndexState::Invalid)
    {
        let ready = crate::analysis::evidence::index_catalog_in(snapshot, access).is_none();
        let usage = usage(snapshot, profile);
        let mut covered_or_rebuilt = Vec::new();
        if ready && usage.covers_week() {
            let covered = redundant_indexes_in(snapshot, access);
            let plans = crate::CheckEngines::Admitted(source.roster()).plans();
            let scans = scan_groups_in(snapshot, access, Some(plans));
            let rebuilt = scans.iter().filter_map(|group| disabled_leading_index(snapshot, group)).collect::<Vec<_>>();
            for (position, index) in snapshot.indexes.iter().enumerate() {
                if covered.iter().any(|(covered, _)| {
                    covered.schema == index.schema && covered.table == index.table && covered.name == index.name
                }) || rebuilt.iter().any(|rebuilt| {
                    rebuilt.schema.eq_ignore_ascii_case(&index.schema)
                        && rebuilt.table.eq_ignore_ascii_case(&index.table)
                        && rebuilt.name.eq_ignore_ascii_case(&index.name)
                }) {
                    covered_or_rebuilt.push(position);
                }
            }
        }
        let fields = snapshot;
        let origin = culprit_model::SectionProvenance {
            engine: source.engine().id(),
            scan_id: Some(fields.id.clone()),
            database: fields.identity.clone(),
            taken_at: culprit_model::UtcInstant::parse(&fields.taken_at)?,
        };
        let invalid = InvalidIndexFacts {
            catalog_available: ready,
            watched_a_week: usage.covers_week(),
            rate_days: counter_days_for_rate(snapshot),
            covered_or_rebuilt,
        };
        Some(InvalidIndexCheck::bind(base, Contributed::new(origin, invalid), declaration()))
    } else {
        None
    };
    Ok(UnusedCheck { portable: CatalogCheck::bind(base, facts, CatalogRule::Unused, declaration().id), invalid })
}

/// The unused-index findings of `snapshot`: its cases, each worded.
#[cfg(test)]
pub(crate) fn unused_index(snapshot: &Snapshot) -> Vec<Finding> {
    {
        let snapshot: &crate::SnapshotDraft = snapshot;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        super::diagnosis::run_registered(
            ID,
            snapshot,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            crate::CheckEngines::Admitted(&roster).plans(),
        )
    }
}

pub(crate) fn unused_index_finding_id(index: &IndexStat) -> Option<culprit_model::FindingId> {
    culprit_model::FindingId::new(&declaration().id, &unread_subject_key(&index.schema, &index.table)).ok()
}

pub(crate) fn invalid_index_finding_id(index: &IndexStat) -> Option<culprit_model::FindingId> {
    culprit_model::FindingId::new(&declaration().id, &invalid_subject_key(&index_subject_key(index))).ok()
}

/// Unread indexes in the schema view use the same test and keep foreign key backers.
pub(super) fn unused_indexes_in(
    snapshot: &Snapshot,
    access: culprit_model::engine_access::EngineAccess,
) -> Vec<&IndexStat> {
    let rows = search_rows(snapshot);
    let profile = access.profile();
    let usage = usage(snapshot, profile);
    let redundant =
        catalog::redundant(&rows, usage, &snapshot.taken_at, profile.supports_vacuum_and_not_valid_constraints());
    catalog::unused(&rows, usage, &snapshot.taken_at, &redundant, |i| {
        profile.foreign_key_requires_backing_index() && backs_foreign_key(snapshot, &snapshot.indexes[i]).is_some()
    })
    .into_iter()
    .map(|position| &snapshot.indexes[position])
    .collect()
}

/// The foreign key whose columns this index leads with, if any: dropping it would leave that foreign key unindexed.
pub(crate) fn backs_foreign_key<'a>(
    snapshot: &'a Snapshot,
    index: &IndexStat,
) -> Option<&'a culprit_model::catalog::ForeignKey> {
    let keys = index.key_names();
    snapshot.foreign_keys.iter().find(|fk| {
        fk.schema.eq_ignore_ascii_case(&index.schema)
            && fk.table.eq_ignore_ascii_case(&index.table)
            && !fk.columns.is_empty()
            && culprit_checks::indexes::foreign_keys::leads_with_keys(&keys, index.can_seek(&fk.columns), &fk.columns)
    })
}
