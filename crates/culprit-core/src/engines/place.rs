//! Each engine behind the types of its own facts.
//!
//! The generated list has a place for every engine that checks something of its own. Core goes through the list, lends
//! each engine the scan that it opened, and names none of them.
use crate::{
    NativeIndexFacts, NativeQueryCosts, NativeSnapshotFacts, ObservationBody, SnapshotDraft,
    analysis::checks::{KitCheck, context::CheckContext, own},
    engines::OperationalDashboard,
    facts::EngineFact,
};
use culprit_check_kit::{
    Check, CheckDecl, SharedCheck,
    index_findings::links::CatalogLinks,
    own_checks::{BoundCheck, CheckPlace, OwnFacts, OwnIndexAdvice},
    own_dashboard::{DashboardFacts, OwnDashboard, OwnTiles},
    own_history::OwnHistory,
};
use culprit_checks::views::dashboard::family_in;
use culprit_model::{
    BaselineReference, CheckPlans, EngineId, Result, ScanReference, i18n::CatalogKey, reports::advice::IndexCandidate,
};
use culprit_portable_roster::AnyNativePlan;
use std::sync::LazyLock;

culprit_knowledge_roster::engine_places! {
    pub(crate) struct EnginePrepared of
        EngineFact, NativeSnapshotFacts, NativeQueryCosts, NativeIndexFacts and AnyNativePlan,
    placed by EnginePlace
}

static ENGINES: LazyLock<Vec<Box<dyn EnginePlace>>> = LazyLock::new(EnginePrepared::engines);

pub(crate) fn engines() -> impl Iterator<Item = &'static dyn EnginePlace> {
    ENGINES.iter().map(|engine| &**engine)
}

/// `None` is an engine that has nothing of its own.
pub(crate) fn engine_of(id: &EngineId) -> Option<&'static dyn EnginePlace> {
    engines().find(|engine| engine.id() == id)
}

pub(crate) trait EnginePlace: Send + Sync {
    fn id(&self) -> &EngineId;
    /// The checks that only this engine has, with their place in the order.
    fn checks(&'static self) -> Vec<(CheckPlace, Box<dyn KitCheck>)>;
    fn permits_index_on(&self, snapshot: &SnapshotDraft, schema: &str, table: &str) -> bool;
    fn requested_indexes(
        &self,
        context: &CheckContext<'_>,
        plans: CheckPlans<'_>,
        findings: &CatalogLinks<'_>,
    ) -> Result<Vec<IndexCandidate>>;
    fn settings_check<'s>(&self, context: &CheckContext<'s>) -> Result<Option<Box<dyn Check + 's>>>;
    /// What only this engine finds beside a check that every engine shares.
    fn beside<'s>(
        &self,
        check: SharedCheck,
        shared: &'static CheckDecl,
        context: &CheckContext<'s>,
    ) -> Result<Vec<BoundCheck<'s>>>;
    /// Whether an earlier scan can give one of the engine's own facts its start.
    fn compares(&self, snapshot: &SnapshotDraft) -> bool;
    fn compare(&self, previous: &SnapshotDraft, current: &mut SnapshotDraft, scan: &ScanReference);
    /// The earlier scans that the engine's own facts were compared with.
    fn baselines(&self, snapshot: &SnapshotDraft) -> Vec<BaselineReference>;
    /// What the engine adds to the advice to keep a query on one plan.
    fn pinning_note(&self, snapshot: &SnapshotDraft) -> Option<CatalogKey<'static>>;
    /// Whether the engine's tuning advice is about the statements that the scan measured.
    fn advice_covers_workload(&self, snapshot: &SnapshotDraft) -> bool;
    /// The dashboard tiles that the engine fills from its own facts.
    fn tiles(&self, dashboard: &OperationalDashboard<'_>) -> OwnTiles;
    /// The name of every check in the engine's list.
    #[cfg(test)]
    fn listed(&self) -> Vec<&'static str>;
    /// The engine's own checks, bound to one scan but not run.
    #[cfg(test)]
    fn bound<'s>(&'static self, context: &CheckContext<'s>) -> Result<Vec<Box<dyn Check + 's>>>;
}

/// Where one engine's facts stand in Core's unions.
pub(crate) struct Place<Own: OwnIndexAdvice> {
    engine: EngineId,
    fact: fn(&EngineFact) -> Option<&Own>,
    recorded: fn(&NativeSnapshotFacts) -> Option<&Own::Recorded>,
    measured: fn(&NativeQueryCosts) -> Option<&Own::Measured>,
    on_index: fn(&NativeIndexFacts) -> Option<&Own::OnIndex>,
    pub(crate) planned: fn(&AnyNativePlan) -> Option<&Own::Planned>,
    pub(crate) prepared: for<'p, 's> fn(&'p EnginePrepared<'s>) -> &'p Own::Prepared<'s>,
}

impl<Own: OwnIndexAdvice> Place<Own> {
    pub(crate) fn facts<'s>(&self, snapshot: &'s SnapshotDraft) -> OwnFacts<'s, Own> {
        let own = snapshot.observations.iter().filter_map(|row| (self.fact)(row.body.engine_fact()?));
        OwnFacts {
            observed: own.filter(|fact| fact.is_about(&snapshot.server, snapshot.identity.as_ref())).collect(),
            recorded: snapshot.native.as_ref().and_then(self.recorded),
            failures: snapshot.log_failures().collect(),
        }
    }

    pub(crate) fn measured<'s>(&self, snapshot: &'s SnapshotDraft, statement: usize) -> Option<&'s Own::Measured> {
        (self.measured)(snapshot.queries().get(statement)?.costs.as_ref()?.native.as_ref()?)
    }

    pub(crate) fn on_index<'s>(&self, snapshot: &'s SnapshotDraft, index: usize) -> Option<&'s Own::OnIndex> {
        (self.on_index)(snapshot.indexes.get(index)?.native.as_ref()?)
    }
}

impl<Own: OwnIndexAdvice + OwnHistory + OwnDashboard> EnginePlace for Place<Own>
where
    EngineFact: From<Own>,
{
    fn id(&self) -> &EngineId {
        &self.engine
    }

    fn checks(&'static self) -> Vec<(CheckPlace, Box<dyn KitCheck>)> {
        own::checks(self)
    }

    fn permits_index_on(&self, snapshot: &SnapshotDraft, schema: &str, table: &str) -> bool {
        own::engine_permits_index_on(self, snapshot, schema, table)
    }

    fn requested_indexes(
        &self,
        context: &CheckContext<'_>,
        plans: CheckPlans<'_>,
        findings: &CatalogLinks<'_>,
    ) -> Result<Vec<IndexCandidate>> {
        own::engine_requests(self, context, plans, findings)
    }

    fn settings_check<'s>(&self, context: &CheckContext<'s>) -> Result<Option<Box<dyn Check + 's>>> {
        own::engine_settings_check(self, context)
    }

    fn beside<'s>(
        &self,
        check: SharedCheck,
        shared: &'static CheckDecl,
        context: &CheckContext<'s>,
    ) -> Result<Vec<BoundCheck<'s>>> {
        own::engine_beside(self, check, shared, context)
    }

    fn compares(&self, snapshot: &SnapshotDraft) -> bool {
        self.facts(snapshot).observed.iter().any(|fact| fact.comparison().is_some())
    }

    fn compare(&self, previous: &SnapshotDraft, current: &mut SnapshotDraft, scan: &ScanReference) {
        let earlier = self.facts(previous);
        for row in &mut current.observations {
            let Some(own) = row.body.engine_fact().and_then(self.fact) else { continue };
            let Some(comparison) = own.comparison() else { continue };
            row.body = ObservationBody::Engine(comparison(own, &earlier, scan).into());
        }
    }

    fn baselines(&self, snapshot: &SnapshotDraft) -> Vec<BaselineReference> {
        Own::baselines(&self.facts(snapshot))
    }

    fn pinning_note(&self, snapshot: &SnapshotDraft) -> Option<CatalogKey<'static>> {
        Own::pinning_note(&self.facts(snapshot))
    }

    fn advice_covers_workload(&self, snapshot: &SnapshotDraft) -> bool {
        snapshot.workload.as_ref().is_some_and(|workload| Own::advice_covers(&self.facts(snapshot), workload))
    }

    fn tiles(&self, dashboard: &OperationalDashboard<'_>) -> OwnTiles {
        let snapshot = dashboard.source.wire();
        Own::tiles(&DashboardFacts {
            facts: self.facts(snapshot),
            sources: &snapshot.sources,
            has_signals: dashboard.readings.pressure.is_some_and(|pressure| !pressure.signals.is_empty()),
            product: family_in(&snapshot.server, dashboard.source.engine().spec()),
            headline: &|slot| dashboard.findings.headline(slot),
        })
    }

    #[cfg(test)]
    fn listed(&self) -> Vec<&'static str> {
        use culprit_check_kit::ListedCheck;
        <Own::Listed as ListedCheck>::ALL.iter().map(|check| check.name()).collect()
    }

    #[cfg(test)]
    fn bound<'s>(&'static self, context: &CheckContext<'s>) -> Result<Vec<Box<dyn Check + 's>>> {
        own::engine_bound(self, context)
    }
}

#[cfg(test)]
pub(crate) mod tests;
