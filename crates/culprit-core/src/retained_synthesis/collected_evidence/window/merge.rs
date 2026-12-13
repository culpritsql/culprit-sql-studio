//! Bind the selected original rows and parse only the plan chosen by the window policy.
use super::{Part, PreparedPopulation, PublishedResourceWindow, Result, RetainedAccess, invalid};
use crate::retained_synthesis::collected_evidence::groups;
use crate::telemetry::{PlanDefinition, TelemetryRecord};
use culprit_evidence::original_projection::window::merge::{QuerySource, WindowRuntime};
use culprit_model::locate_error;
use culprit_mssql::query_store::page_server_reads::PageServerReadStatistics;
use std::collections::BTreeMap;

pub(super) struct NativeInputs<'a> {
    runtime: WindowRuntime<'a, PageServerReadStatistics>,
    plans: BTreeMap<&'a str, &'a PlanDefinition>,
}

impl<'a> NativeInputs<'a> {
    pub(super) fn from_parts(parts: &[Part<'a>]) -> Result<Self> {
        let first = parts.first().ok_or_else(|| locate_error!(invalid()))?;
        let source = first.original.source();
        let scope = QuerySource { target: &source.target, partition: &source.partition, name: &source.source };
        let mut runtime = WindowRuntime::new(scope, first.prepared.population.clone());
        let mut plans = BTreeMap::<&str, &PlanDefinition>::new();
        for part in parts {
            let rows = part.original.records().iter().filter_map(|row| match &row.row().record {
                TelemetryRecord::QueryRuntime(row) => Some(row),
                TelemetryRecord::PlanDefinition(plan) => {
                    plans
                        .entry(&plan.id)
                        .and_modify(|known| {
                            if !known.plan.is_available() && plan.plan.is_available() {
                                *known = plan;
                            }
                        })
                        .or_insert(plan);
                    None
                }
                _ => None,
            });
            runtime = runtime.include(&part.input, rows)?;
        }
        Ok(Self { runtime, plans })
    }

    pub(super) fn prepare(
        self,
        populations: impl IntoIterator<Item = PreparedPopulation>,
        observed: &PublishedResourceWindow,
        engine: RetainedAccess<'_>,
    ) -> Result<PreparedPopulation> {
        self.runtime.merge(populations, observed, |id, limitations| {
            groups::plan(self.plans.get(id).copied(), engine, limitations)
        })
    }
}
