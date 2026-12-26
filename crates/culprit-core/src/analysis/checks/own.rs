//! The checks that only one engine has, run over Core's own rows. Each engine's list says which there are and where they
//! come in the order.
use super::{BuiltinCheck, KitCheck, context::CheckContext};
use crate::{
    Finding, ResolvedSnapshot, SnapshotDraft,
    engines::place::{Place, engine_of, engines},
};
use culprit_check_kit::{
    Check, CheckDecl, Contributions, Scan, SharedCheck,
    engine_policy::AnalysisPolicies,
    index_findings::links::CatalogLinks,
    index_remedy::IndexCatalog,
    own_checks::{
        BoundCheck, CatalogRead, CheckPlace, IndexUse, OwnCheck, OwnEvidence, OwnFacts, OwnIndexAdvice, in_order,
    },
    statement_handle::{AppStatement, admitted_plans, app_statements},
};
use culprit_model::{
    CheckPlans, EngineRefusal, ResolvedServer, Result, SectionProvenance, i18n::CatalogKey, plan::PortablePlan,
    reports::advice::IndexCandidate, resources::SpaceUsage,
};
use std::sync::LazyLock;

static CHECKS: LazyLock<Vec<(CheckPlace, Box<dyn KitCheck>)>> =
    LazyLock::new(|| engines().flat_map(|engine| engine.checks()).collect());

/// Core's table with each engine's own checks in the places that they chose.
pub(super) fn ordered(table: impl Iterator<Item = BuiltinCheck>) -> Vec<Slot> {
    let own: Vec<(CheckPlace, Slot)> =
        CHECKS.iter().map(|(place, check)| (*place, Slot { check: &**check, shared: None })).collect();
    let listed = |check: BuiltinCheck| {
        let name = check.declaration().id.as_str();
        SharedCheck::ALL.iter().copied().find(|listed| listed.name() == name)
    };
    in_order(table.map(|check| (listed(check), Slot { check, shared: listed(check) })), &own)
}

/// One check of the order. A check that every engine shares brings along what the engine of the scan finds beside it.
#[derive(Clone, Copy)]
pub(super) struct Slot {
    check: BuiltinCheck,
    shared: Option<SharedCheck>,
}

impl KitCheck for Slot {
    fn declaration(&self) -> &'static CheckDecl {
        self.check.declaration()
    }

    fn observed(&self, snapshot: &SnapshotDraft) -> Option<bool> {
        self.check.observed(snapshot)
    }

    fn diagnose(&self, context: &CheckContext<'_>) -> Result<Vec<Finding>> {
        let mut findings = self.check.diagnose(context)?;
        if let Some(shared) = self.shared {
            for own in beside(shared, self.declaration(), context)? {
                findings.extend(context.evaluate(&*own)?);
            }
        }
        Ok(findings)
    }
}

/// Whether the engine's own catalog lets an index on this table be advised. An engine that recorded nothing about it
/// has no objection.
pub(crate) fn permits_index_on(snapshot: &SnapshotDraft, schema: &str, table: &str) -> bool {
    engine_of(&snapshot.server.engine).is_none_or(|engine| engine.permits_index_on(snapshot, schema, table))
}

/// The indexes that the engine's optimizer asked for.
pub(crate) fn requested_indexes(
    source: ResolvedSnapshot<'_>,
    plans: CheckPlans<'_>,
    findings: &CatalogLinks<'_>,
) -> Result<Vec<IndexCandidate>> {
    let Some(engine) = engine_of(&source.wire().server.engine) else { return Ok(Vec::new()) };
    if source.wire().missing_indexes.is_empty() {
        return Ok(Vec::new());
    }
    let inputs = crate::analysis::portable::ScanInputs::new(source)?;
    let supplied = Contributions::default();
    let scan = inputs.scan(&supplied)?;
    engine.requested_indexes(&CheckContext::new(source, &scan)?, plans, findings)
}

pub(crate) fn checks<Own: OwnIndexAdvice>(place: &'static Place<Own>) -> Vec<(CheckPlace, Box<dyn KitCheck>)> {
    Own::CHECKS.iter().map(|check| (check.place, Box::new(Bound { place, check }) as Box<dyn KitCheck>)).collect()
}

pub(crate) fn engine_permits_index_on<Own: OwnIndexAdvice>(
    place: &Place<Own>,
    snapshot: &SnapshotDraft,
    schema: &str,
    table: &str,
) -> bool {
    let tables = Box::new(snapshot.tables.iter().map(|row| (row.schema.as_str(), row.name.as_str())));
    Own::permits_index_on(&place.facts(snapshot), CatalogRead { sources: &snapshot.sources, tables }, schema, table)
}

pub(crate) fn engine_requests<Own: OwnIndexAdvice>(
    place: &Place<Own>,
    context: &CheckContext<'_>,
    plans: CheckPlans<'_>,
    findings: &CatalogLinks<'_>,
) -> Result<Vec<IndexCandidate>> {
    Own::requested_indexes(&Evidence { place, context, plans }, findings)
}

pub(crate) fn engine_pinning_note<Own: OwnIndexAdvice>(
    place: &Place<Own>,
    snapshot: &SnapshotDraft,
) -> Option<CatalogKey<'static>> {
    Own::pinning_note(&place.facts(snapshot))
}

pub(crate) fn engine_advice_covers_workload<Own: OwnIndexAdvice>(place: &Place<Own>, snapshot: &SnapshotDraft) -> bool {
    snapshot.workload.as_ref().is_some_and(|workload| Own::advice_covers(&place.facts(snapshot), workload))
}

/// How the engine of this scan judges its settings. `None` for an engine that has nothing of its own.
pub(crate) fn settings_check<'s>(context: &CheckContext<'s>) -> Result<Option<Box<dyn Check + 's>>> {
    let Some(engine) = engine_of(&context.source.wire().server.engine) else { return Ok(None) };
    engine.settings_check(context)
}

pub(crate) fn engine_settings_check<'s, Own: OwnIndexAdvice>(
    place: &Place<Own>,
    context: &CheckContext<'s>,
) -> Result<Option<Box<dyn Check + 's>>> {
    Own::settings_check(&Evidence { place, context, plans: context.source.plans() })
}

/// What the engine of this scan finds beside a check that every engine shares.
fn beside<'s>(
    check: SharedCheck,
    shared: &'static CheckDecl,
    context: &CheckContext<'s>,
) -> Result<Vec<BoundCheck<'s>>> {
    let Some(engine) = engine_of(&context.source.wire().server.engine) else { return Ok(Vec::new()) };
    engine.beside(check, shared, context)
}

pub(crate) fn engine_beside<'s, Own: OwnIndexAdvice>(
    place: &Place<Own>,
    check: SharedCheck,
    shared: &'static CheckDecl,
    context: &CheckContext<'s>,
) -> Result<Vec<BoundCheck<'s>>> {
    let evidence = Evidence { place, context, plans: context.source.plans() };
    let mut found = Vec::new();
    for own in Own::BESIDE.iter().filter(|own| own.check == check) {
        let Some(bound) = (own.bind)(shared, &evidence)? else { continue };
        // Under a name of its own, nobody could tell which check a finding belongs to.
        if !std::ptr::eq(bound.declaration(), shared) {
            return Err(EngineRefusal::InvalidSource.into());
        }
        found.push(bound);
    }
    Ok(found)
}

/// The engine's own checks, bound to one scan but not run.
#[cfg(test)]
pub(crate) fn bound<'s>(context: &CheckContext<'s>) -> Result<Vec<Box<dyn Check + 's>>> {
    engine_of(&context.source.wire().server.engine).unwrap().bound(context)
}

#[cfg(test)]
pub(crate) fn engine_bound<'s, Own: OwnIndexAdvice>(
    place: &'static Place<Own>,
    context: &CheckContext<'s>,
) -> Result<Vec<Box<dyn Check + 's>>> {
    Own::CHECKS.iter().map(|check| Bound { place, check }.bind(context)).collect()
}

struct Bound<Own: OwnIndexAdvice> {
    place: &'static Place<Own>,
    check: &'static OwnCheck<Own>,
}

impl<Own: OwnIndexAdvice> KitCheck for Bound<Own> {
    fn declaration(&self) -> &'static CheckDecl {
        self.check.declaration
    }

    fn observed(&self, snapshot: &SnapshotDraft) -> Option<bool> {
        self.check.observed.map(|observed| observed(&self.place.facts(snapshot)))
    }

    fn diagnose(&self, context: &CheckContext<'_>) -> Result<Vec<Finding>> {
        context.evaluate(&*self.bind(context)?)
    }
}

impl<Own: OwnIndexAdvice> Bound<Own> {
    fn bind<'s>(&self, context: &CheckContext<'s>) -> Result<Box<dyn Check + 's>> {
        (self.check.bind)(&Evidence { place: self.place, context, plans: context.source.plans() })
    }
}

/// What the scan lends, seen from one engine's place.
struct Evidence<'c, 's, Own: OwnIndexAdvice> {
    place: &'c Place<Own>,
    context: &'c CheckContext<'s>,
    plans: CheckPlans<'c>,
}

impl<'s, Own: OwnIndexAdvice> OwnEvidence<'s, Own> for Evidence<'_, 's, Own> {
    fn scan(&self) -> &'s Scan<'s> {
        self.context.scan()
    }

    fn origin(&self) -> SectionProvenance {
        crate::analysis::portable::scan_origin(self.context.source, self.context.base())
    }

    fn server(&self) -> ResolvedServer<'s> {
        self.context.source.server()
    }

    fn policies(&self) -> &'s AnalysisPolicies {
        self.context.source.policies()
    }

    fn facts(&self) -> OwnFacts<'s, Own> {
        self.place.facts(self.context.source.wire())
    }

    fn measured(&self, statement: usize) -> Option<&'s Own::Measured> {
        self.place.measured(self.context.source.wire(), statement)
    }

    fn on_index(&self, index: usize) -> Option<&'s Own::OnIndex> {
        self.place.on_index(self.context.source.wire(), index)
    }

    fn app_statements(&self) -> Result<Vec<AppStatement<'s, Own::Planned>>> {
        app_statements(self.context.base(), self.context.source.wire().queries(), self.plans, self.place.planned)
    }

    fn spaces(&self) -> Vec<&'s SpaceUsage> {
        self.context.source.wire().spaces().collect()
    }

    fn plans(&self) -> Result<Vec<Option<&'s PortablePlan>>> {
        admitted_plans(self.context.base(), self.context.source.wire().queries(), self.plans)
    }

    fn catalog(&self) -> Result<Box<dyn IndexCatalog<'s> + 's>> {
        Ok(Box::new(self.context.catalog()?))
    }

    fn index_use(&self) -> Result<IndexUse> {
        let scans = self.context.scans()?;
        let catalog = scans.catalog();
        let catalog_available = catalog.available();
        Ok(IndexUse {
            catalog_available,
            watched_a_week: catalog.usage().covers_week(),
            rate_days: catalog.reading().days,
            covered_or_rebuilt: if catalog_available { scans.covered_or_rebuilt()? } else { Vec::new() },
        })
    }

    fn prepared(&self) -> &Own::Prepared<'s> {
        (self.place.prepared)(&self.context.own)
    }
}

#[cfg(test)]
mod clickhouse_tests;
#[cfg(test)]
pub(in crate::analysis::checks) mod mssql_tests;
#[cfg(test)]
mod mysql_tests;
#[cfg(test)]
mod sqlite_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod yugabyte_tests;
