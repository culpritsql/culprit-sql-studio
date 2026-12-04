//! The upper registry calls the same Kit diagnosis as a portable consumer.

use culprit_check_kit::{CheckDecl, MetricEvidence, MetricValue, Scan};
use culprit_model::{Engine, MetricKey, Result, SnapshotBase, Unit};

/// Evidence projected by the owner from this exact admitted acquisition.
pub(crate) struct Bound<'a, T> {
    base: &'a SnapshotBase,
    value: T,
}

impl<'a, T> Bound<'a, T> {
    pub(crate) fn new(base: &'a SnapshotBase, value: T) -> Self {
        Self { base, value }
    }

    pub(crate) fn get(&self, scan: &Scan<'_>) -> Option<&T> {
        std::ptr::eq(self.base, scan.base()).then_some(&self.value)
    }
}

pub(crate) fn number(key: &'static str, value: f64, unit: Unit) -> Result<MetricEvidence> {
    Ok(MetricEvidence { key: Some(MetricKey::parse(key)?), value: MetricValue::Number { value, unit } })
}

/// The upper evidence assessment supplies the native qualification while the Kit has no E4 slots.
pub(crate) fn native_assessment(_: &Scan<'_>) -> bool {
    false
}

pub(crate) fn legacy_info(
    declaration: &CheckDecl,
    engines: culprit_core::CheckEngines<'_>,
    title: String,
    description: String,
) -> culprit_core::CheckInfo {
    let engines = engines.roster().into_iter().flat_map(|roster| roster.engines());
    declaration.info(engines, title, description)
}

pub(crate) fn product_label(engine: Engine, server: &culprit_model::ServerInfo) -> &'static str {
    let profile = engine.spec();
    profile.product(&server.product).map_or_else(|| profile.label(), |product| product.label)
}

/// Keep the old registry and assessment contract while the upper pipeline also runs legacy checks.
macro_rules! kit_entry {
    ($legacy:ident: $info:ident, decide = $prepare:path, evidence = $evidence:expr $(,)?) => {
        pub struct $legacy;

        const _: () = {
            use culprit_core::Check as LegacyCheck;
            impl LegacyCheck for $legacy {
                fn info_in(&self, engines: culprit_core::CheckEngines<'_>) -> culprit_core::CheckInfo {
                    $info(engines)
                }

                fn run_in(
                    &self,
                    snapshot: &culprit_core::SnapshotDraft,
                    access: culprit_core::EngineAccess,
                    plans: culprit_core::CheckPlans<'_>,
                ) -> Vec<culprit_core::Finding> {
                    let Some(owner) = access.resolved() else { return Vec::new() };
                    let contributions = culprit_check_kit::Contributions::default();
                    let Ok(paired) = snapshot.checked_pair() else { return Vec::new() };
                    let Ok(scan) = culprit_check_kit::Scan::open(paired.base(), owner, &contributions) else {
                        return Vec::new();
                    };
                    let diagnosis = $prepare(snapshot, access, plans, paired.base());
                    culprit_check_kit::Check::run(&diagnosis, &scan)
                        .unwrap_or_default()
                        .into_iter()
                        .map(Into::into)
                        .collect()
                }

                fn evidence_in(
                    &self,
                    snapshot: &culprit_core::SnapshotDraft,
                    access: culprit_core::EngineAccess,
                ) -> culprit_core::CheckEvidence {
                    crate::evidence::assess_in($evidence, snapshot, access)
                }
            }
        };
    };
}

pub(crate) use kit_entry;
