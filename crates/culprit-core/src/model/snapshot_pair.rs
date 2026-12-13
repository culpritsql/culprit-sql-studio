//! Join settled portable measurements to their position-bound native companions.

use std::collections::BTreeMap;

use culprit_model::{
    EngineId, NativeIdentity, OwnerVisitor, SnapshotBase, SnapshotBaseFields, UtcInstant, catalog,
    resources as portable_resources, waits as portable_waits, workload as portable_workload,
};
use culprit_mssql::suspect_pages::{SuspectPagesRead, validate_scan_read};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{
    Observation, SNAPSHOT_FORMAT, WorkloadNative, WorkloadPlanSlot,
    signals::{ContentionBaseline, EscalationBaseline},
    telemetry::ResourceMeasurement,
    waits::PressureNative,
};
use culprit_model::error::Result;
use culprit_mssql::{
    catalog::{
        index_operations::contention::IndexContention,
        projection::{MssqlIndexExt, MssqlTableExt},
    },
    plan_cache::PlanCacheUse,
    query_store::compilation::baseline::CompilationBaseline,
    workload_advice::TuningAdvice,
};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_postgres_knowledge::timescale::HypertableStorage;
use culprit_protocol::runtime_population::RuntimePopulationProperties;
use culprit_yugabyte_knowledge::catalog_scan::{DocdbIndex, DocdbTable};

use super::{SnapshotDraft, scan_request::RecordedScanRequest};

mod acquisition;
pub use acquisition::SnapshotAcquisition;
mod catalog_rows;
mod target;
mod workload_rows;

/// Native facts as received from one snapshot owner. Indexed companions address original row positions.
#[derive(Clone, Debug, culprit_model::EngineOwners)]
pub struct SnapshotNative {
    pub owner: EngineId,
    pub observations: Vec<Observation>,
    pub suspect_pages: Option<SuspectPagesRead>,
    pub native_workload_selector: Option<NativeIdentity>,
    pub population_properties: RuntimePopulationProperties,
    pub workload: WorkloadNative,
    pub tables: BTreeMap<usize, TableNative>,
    pub indexes: BTreeMap<usize, IndexNative>,
    pub resource_measurements: BTreeMap<usize, Box<ResourceMeasurement>>,
    pub wait_categories: BTreeMap<usize, String>,
    pub pressure: Option<PressureNative>,
    pub plan_cache: Option<PlanCacheUse>,
    pub tuning: Option<TuningAdvice>,
    pub escalations_before: Option<EscalationBaseline>,
    pub compilations_before: Option<CompilationBaseline>,
    pub contention_before: Option<ContentionBaseline>,
    pub redaction_stamps: Option<culprit_model::RedactionStamps>,
}

#[derive(Clone, Debug, culprit_model::EngineOwners)]
pub struct TableNative {
    pub schema: String,
    pub name: String,
    pub mssql: Option<MssqlTableExt>,
    pub hypertable: Option<HypertableStorage>,
    pub docdb: Option<DocdbTable>,
}

#[derive(Clone, Debug, culprit_model::EngineOwners)]
pub struct IndexNative {
    pub schema: String,
    pub table: String,
    pub name: String,
    pub mssql: Option<MssqlIndexExt>,
    pub contention: Option<IndexContention>,
    pub docdb: Option<DocdbIndex>,
}

impl SnapshotNative {
    pub fn empty(owner: EngineId) -> Self {
        Self {
            owner,
            observations: Vec::new(),
            suspect_pages: None,
            native_workload_selector: None,
            population_properties: BTreeMap::new(),
            workload: WorkloadNative::default(),
            tables: BTreeMap::new(),
            indexes: BTreeMap::new(),
            resource_measurements: BTreeMap::new(),
            wait_categories: BTreeMap::new(),
            pressure: None,
            plan_cache: None,
            tuning: None,
            escalations_before: None,
            compilations_before: None,
            contention_before: None,
            redaction_stamps: None,
        }
    }

    pub fn record_tables(&mut self, rows: Vec<crate::TableStat>) -> Vec<catalog::TableStat> {
        let (portable, native) = catalog_rows::split_tables(rows);
        self.tables = native;
        portable
    }

    pub fn record_indexes(&mut self, rows: Vec<crate::IndexStat>) -> Vec<catalog::IndexStat> {
        let (portable, native) = catalog_rows::split_indexes(rows);
        self.indexes = native;
        portable
    }

    pub fn record_resources(&mut self, rows: Vec<crate::ResourceSample>) -> Vec<portable_resources::ResourceSample> {
        let (portable, native) = catalog_rows::split_resources(rows);
        self.resource_measurements = native;
        portable
    }

    pub fn record_waits(&mut self, rows: Vec<crate::WaitStat>) -> Vec<portable_waits::WaitStat> {
        let (portable, native) = split_waits(rows);
        self.wait_categories = native;
        portable
    }

    pub fn record_workload(
        &mut self,
        workload: Option<crate::Workload>,
    ) -> Result<Option<portable_workload::Workload>> {
        let (portable, native) = workload_rows::split(workload)?;
        self.workload = native;
        Ok(portable)
    }

    pub fn record_request(
        &mut self,
        options: &culprit_model::snapshot_options::SnapshotOptions,
    ) -> Option<portable_resources::ScanRequestSummary> {
        let request = RecordedScanRequest::from_options(Some(options));
        self.native_workload_selector = request.native_workload_selector;
        request.scan_request
    }
}

/// A checked pair. Editing an intake draft requires assembling a fresh pair before it becomes saved evidence.
#[derive(Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(owner = Self::admission_owner)]
pub struct Snapshot {
    base: SnapshotBase,
    native: SnapshotNative,
}

impl Snapshot {
    fn admission_owner(&self) -> Option<EngineId> {
        Some(self.native.owner.clone())
    }

    pub fn from_parts(base: SnapshotBase, native: SnapshotNative) -> Result<Self> {
        let fields = base.fields();
        if fields.server.engine != native.owner
            || fields
                .scan_request
                .as_ref()
                .is_some_and(|request| request.population == portable_resources::PopulationIntent::Explicit)
                != native.native_workload_selector.is_some()
            || native.native_workload_selector.as_ref().is_some_and(|selector| !selector.is_valid())
            || (native.pressure.is_some() && fields.pressure.is_none())
            || native.tables.iter().any(|(i, facts)| {
                fields.tables.get(*i).is_none_or(|row| {
                    row.schema != facts.schema
                        || row.name != facts.name
                        || ((facts.hypertable.is_some() || facts.docdb.is_some()) && row.storage.is_none())
                })
            })
            || native.indexes.iter().any(|(i, facts)| {
                fields
                    .indexes
                    .get(*i)
                    .is_none_or(|row| row.schema != facts.schema || row.table != facts.table || row.name != facts.name)
            })
            || native.resource_measurements.iter().any(|(i, facts)| {
                fields.resources.get(*i).is_none_or(|row| !catalog_rows::matches_resource(row, facts))
            })
            || native.wait_categories.keys().any(|i| *i >= fields.waits.len())
        {
            return Err(invalid_pair());
        }
        validate_suspect_pages(&fields.server, fields.identity.as_ref(), native.suspect_pages.as_ref())?;
        if let Some(catalog) = &fields.runtime_populations {
            culprit_protocol::runtime_population::NativeRuntimePopulationCatalog::from_catalog(
                catalog,
                &native.population_properties,
            )?;
        } else if !native.population_properties.is_empty() {
            return Err(invalid_pair());
        }
        if let Some(workload) = &fields.workload {
            native.workload.validate(workload)?;
        } else if !native.workload.queries.is_empty() || !native.workload.population_properties.is_empty() {
            return Err(invalid_pair());
        }
        let pair = Self { base, native };
        OwnerVisitor::collect(&pair).map_err(|_| invalid_pair())?;
        Ok(pair)
    }

    pub fn base(&self) -> &SnapshotBase {
        &self.base
    }

    pub fn native(&self) -> &SnapshotNative {
        &self.native
    }

    pub(crate) fn recorded_options(&self) -> Result<Option<culprit_model::snapshot_options::SnapshotOptions>> {
        RecordedScanRequest {
            scan_request: self.base.fields().scan_request.clone(),
            native_workload_selector: self.native.native_workload_selector.clone(),
        }
        .into_options()
        .map_err(|_| invalid_pair())
    }

    pub fn mssql_suspect_pages(&self) -> Option<&SuspectPagesRead> {
        self.native.suspect_pages.as_ref()
    }

    pub fn set_mssql_suspect_pages(&mut self, read: Option<SuspectPagesRead>) -> Result<()> {
        let fields = self.base.fields();
        validate_suspect_pages(&fields.server, fields.identity.as_ref(), read.as_ref())?;
        self.native.suspect_pages = read;
        Ok(())
    }

    pub fn clear_mssql_suspect_pages(&mut self) {
        self.native.suspect_pages = None;
    }

    pub fn plan_at(&self, query: usize, slot: WorkloadPlanSlot) -> Result<Option<Plan>> {
        let workload = self.base.fields().workload.as_ref().ok_or_else(invalid_pair)?;
        self.native.workload.plan_at(workload, query, slot)
    }
}

impl SnapshotDraft {
    pub(crate) fn withdraw_declared_originals_for_sharing(&mut self) {
        use crate::{ObservationBody, observation::DeclaredSample};

        let mut had_suspect_page_samples = false;
        self.observations.retain(|row| match &row.body {
            ObservationBody::DeclaredSample(sample) => match sample {
                DeclaredSample::SuspectPages(_) => {
                    had_suspect_page_samples = true;
                    false
                }
            },
            _ => true,
        });
        if let Some((source, reason)) =
            culprit_mssql::suspect_pages::withdraw_original(&mut self.suspect_pages, had_suspect_page_samples)
        {
            self.record_unavailable_evidence(source, reason);
        }
    }

    pub(crate) fn set_portable_workload(
        &mut self,
        workload: Option<portable_workload::Workload>,
        native: WorkloadNative,
    ) -> Result<()> {
        self.workload = native.join(workload)?;
        Ok(())
    }
}

impl TryFrom<SnapshotDraft> for Snapshot {
    type Error = culprit_model::error::Error;

    fn try_from(draft: SnapshotDraft) -> Result<Self> {
        if draft.format != SNAPSHOT_FORMAT {
            return Err(invalid_pair());
        }
        let request = RecordedScanRequest::from_options(draft.options.as_ref());
        let (tables, native_tables) = catalog_rows::split_tables(draft.tables);
        let (indexes, native_indexes) = catalog_rows::split_indexes(draft.indexes);
        let (resources, resource_measurements) = catalog_rows::split_resources(draft.resources);
        let (waits, wait_categories) = split_waits(draft.waits);
        let (workload, workload_native) = workload_rows::split(draft.workload)?;
        let (pressure, native_pressure) =
            draft.pressure.map_or((None, None), |pressure| (Some(pressure.base), Some(pressure.native)));
        let native = SnapshotNative {
            owner: draft.server.engine.clone(),
            observations: draft.observations,
            suspect_pages: draft.suspect_pages,
            native_workload_selector: request.native_workload_selector,
            population_properties: BTreeMap::new(),
            workload: workload_native,
            tables: native_tables,
            indexes: native_indexes,
            resource_measurements,
            wait_categories,
            pressure: native_pressure,
            plan_cache: draft.plan_cache,
            tuning: draft.tuning,
            escalations_before: draft.escalations_before,
            compilations_before: draft.compilations_before,
            contention_before: draft.contention_before,
            redaction_stamps: draft.redaction_stamps,
        };
        let base = SnapshotBase::assemble(
            SnapshotBaseFields {
                id: draft.id,
                connection: draft.connection,
                environment: draft.environment,
                taken_at: UtcInstant::parse(&draft.taken_at)?,
                duration_ms: draft.duration_ms,
                server: draft.server,
                identity: draft.identity,
                runtime_populations: draft.runtime_populations,
                workload,
                query_families: draft.query_families,
                tables,
                indexes,
                columns: draft.columns,
                foreign_keys: draft.foreign_keys,
                missing_indexes: draft.missing_indexes,
                statistics: draft.statistics,
                constraints: draft.constraints,
                histograms: draft.histograms,
                settings: draft.settings,
                waits,
                resources,
                pressure,
                deadlocks: draft.deadlocks,
                evictions_before: draft.evictions_before,
                sizes_before: draft.sizes_before,
                scan_request: request.scan_request,
                notes: draft.notes,
                sources: draft.sources,
            },
            culprit_model::Coverage::default(),
        )?;
        Self::from_parts(base, native)
    }
}

impl Snapshot {
    pub fn into_draft(self) -> Result<SnapshotDraft> {
        let base = self.base.into_fields();
        let native = self.native;
        if !native.population_properties.is_empty() || !native.workload.population_properties.is_empty() {
            return Err(invalid_pair());
        }
        let workload = native.workload.join(base.workload)?;
        let request = RecordedScanRequest {
            scan_request: base.scan_request,
            native_workload_selector: native.native_workload_selector,
        };
        Ok(SnapshotDraft {
            format: SNAPSHOT_FORMAT,
            id: base.id,
            connection: base.connection,
            environment: base.environment,
            taken_at: base.taken_at.to_string(),
            duration_ms: base.duration_ms,
            server: base.server,
            identity: base.identity,
            observations: native.observations,
            suspect_pages: native.suspect_pages,
            runtime_populations: base.runtime_populations,
            workload,
            tables: catalog_rows::join_tables(base.tables, native.tables),
            indexes: catalog_rows::join_indexes(base.indexes, native.indexes),
            columns: base.columns,
            foreign_keys: base.foreign_keys,
            missing_indexes: base.missing_indexes,
            statistics: base.statistics,
            waits: join_waits(base.waits, native.wait_categories),
            resources: catalog_rows::join_resources(base.resources, native.resource_measurements),
            settings: base.settings,
            notes: base.notes,
            pressure: base
                .pressure
                .map(|base| crate::waits::Pressure { base, native: native.pressure.unwrap_or_default() }),
            options: request.into_options().map_err(|_| invalid_pair())?,
            query_families: base.query_families,
            plan_cache: native.plan_cache,
            tuning: native.tuning,
            deadlocks: base.deadlocks,
            constraints: base.constraints,
            histograms: base.histograms,
            escalations_before: native.escalations_before,
            compilations_before: native.compilations_before,
            contention_before: native.contention_before,
            evictions_before: base.evictions_before,
            sizes_before: base.sizes_before,
            sources: base.sources,
            redaction_stamps: native.redaction_stamps,
        })
    }
}

impl SnapshotDraft {
    /// Assemble the portable base and validate its native companions without consuming the draft.
    pub fn checked_pair(&self) -> Result<Snapshot> {
        Snapshot::try_from(self.clone())
    }

    pub fn mssql_suspect_pages(&self) -> Option<&SuspectPagesRead> {
        self.suspect_pages.as_ref()
    }

    pub fn set_mssql_suspect_pages(&mut self, read: Option<SuspectPagesRead>) -> Result<()> {
        validate_suspect_pages(&self.server, self.identity.as_ref(), read.as_ref())?;
        self.suspect_pages = read;
        Ok(())
    }

    pub fn clear_mssql_suspect_pages(&mut self) {
        self.suspect_pages = None;
    }
}

pub(super) fn validate_suspect_pages(
    server: &culprit_model::ServerInfo,
    identity: Option<&culprit_model::DatabaseIdentity>,
    read: Option<&SuspectPagesRead>,
) -> Result<()> {
    let Some(read) = read else { return Ok(()) };
    validate_scan_read(server, identity, read)
}

/// The DTO is private. Both paired and mutable Rust values use the same flat record on the wire.
#[derive(Serialize, Deserialize)]
#[serde(transparent)]
struct SnapshotWire(#[serde(with = "SnapshotDraft")] SnapshotDraft);

impl Serialize for SnapshotDraft {
    fn serialize<S: Serializer>(&self, output: S) -> std::result::Result<S::Ok, S::Error> {
        validate_suspect_pages(&self.server, self.identity.as_ref(), self.suspect_pages.as_ref())
            .map_err(serde::ser::Error::custom)?;
        SnapshotDraft::serialize(self, output)
    }
}

fn deserialize_snapshot_wire<'de, D: Deserializer<'de>>(input: D) -> std::result::Result<SnapshotDraft, D::Error> {
    let value = serde_json::Value::deserialize(input)?;
    let engine_tag = value.pointer("/server/engine").and_then(serde_json::Value::as_str).map(str::to_owned);
    let fragments = engine_tag.as_deref().and_then(crate::engines::advice_fragments_for_read);
    culprit_model::with_optional_engine_advice_fragments(engine_tag.as_deref(), fragments, || {
        serde_json::from_value::<SnapshotWire>(value).map(|wire| wire.0).map_err(serde::de::Error::custom)
    })
}

impl<'de> Deserialize<'de> for SnapshotDraft {
    fn deserialize<D: Deserializer<'de>>(input: D) -> std::result::Result<Self, D::Error> {
        let draft = deserialize_snapshot_wire(input)?;
        Snapshot::try_from(draft.clone()).map_err(serde::de::Error::custom)?;
        Ok(draft)
    }
}

impl Serialize for Snapshot {
    fn serialize<S: Serializer>(&self, output: S) -> std::result::Result<S::Ok, S::Error> {
        SnapshotWire(self.clone().into_draft().map_err(serde::ser::Error::custom)?).serialize(output)
    }
}

impl<'de> Deserialize<'de> for Snapshot {
    fn deserialize<D: Deserializer<'de>>(input: D) -> std::result::Result<Self, D::Error> {
        Self::try_from(deserialize_snapshot_wire(input)?).map_err(serde::de::Error::custom)
    }
}

fn invalid_pair() -> culprit_model::error::Error {
    culprit_model::error_detail::CollectionStop::InvalidPage.error()
}

fn split_waits(values: Vec<crate::WaitStat>) -> (Vec<portable_waits::WaitStat>, BTreeMap<usize, String>) {
    let mut native = BTreeMap::new();
    let portable = values
        .into_iter()
        .enumerate()
        .map(|(i, value)| {
            let category = portable_waits::WaitClass::from_label(&value.category);
            if category.is_none_or(|class| class.category() != value.category) {
                native.insert(i, value.category);
            }
            portable_waits::WaitStat {
                category,
                mechanism: value.mechanism,
                wait_type: value.wait_type,
                wait_ms: value.wait_ms,
                tasks: value.tasks,
            }
        })
        .collect();
    (portable, native)
}

impl From<portable_waits::WaitStat> for crate::WaitStat {
    fn from(value: portable_waits::WaitStat) -> Self {
        bind_wait(value, None)
    }
}

fn bind_wait(value: portable_waits::WaitStat, native_category: Option<String>) -> crate::WaitStat {
    crate::WaitStat {
        category: native_category
            .unwrap_or_else(|| value.category.map_or_else(String::new, |category| category.category().into())),
        mechanism: value.mechanism,
        wait_type: value.wait_type,
        wait_ms: value.wait_ms,
        tasks: value.tasks,
    }
}

fn join_waits(values: Vec<portable_waits::WaitStat>, mut native: BTreeMap<usize, String>) -> Vec<crate::WaitStat> {
    values.into_iter().enumerate().map(|(i, value)| bind_wait(value, native.remove(&i))).collect()
}

#[cfg(test)]
mod tests {
    use super::{BTreeMap, Snapshot, SnapshotBase, SnapshotDraft, WorkloadPlanSlot};
    use culprit_portable_roster::BuiltinPlan as Plan;

    fn demo() -> SnapshotDraft {
        serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap()
    }

    #[test]
    fn checked_snapshot_uses_the_same_flat_wire_and_rejoins_its_plan_slots() {
        let draft = demo();
        let original = serde_json::to_value(&draft).unwrap();
        let checked = Snapshot::try_from(draft).unwrap();
        assert_eq!(checked.base().fields().server.engine, checked.native().owner);
        let wire = serde_json::to_value(&checked).unwrap();
        assert_eq!(wire["format"], crate::SNAPSHOT_FORMAT);
        assert!(wire.get("base").is_none());
        assert!(wire.get("native").is_none());
        assert_eq!(original, wire);
        let reopened: Snapshot = serde_json::from_value(wire).unwrap();
        let query = reopened
            .base()
            .fields()
            .workload
            .as_ref()
            .unwrap()
            .queries
            .iter()
            .position(|query| query.plan.is_some())
            .unwrap();
        let plan = reopened.plan_at(query, WorkloadPlanSlot::Direct).unwrap().unwrap();
        assert_eq!(plan.engine, reopened.native().owner);
    }

    #[test]
    fn split_and_join_preserve_ingress_recompile_facts_in_query_order() {
        let mut draft: SnapshotDraft =
            serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
        let facts = [Some(true), None, Some(false)];
        let rows = &mut draft.workload.as_mut().unwrap().queries;
        for (row, fact) in rows[..facts.len()].iter_mut().zip(facts) {
            // The retained statement alone cannot distinguish a cut directive from an unknown fact.
            row.text = "SELECT ? …".into();
            row.recompile_on_execution = fact;
        }
        let expected = serde_json::to_value(rows).unwrap();
        let checked = Snapshot::try_from(draft).unwrap();
        let portable = &checked.base().fields().workload.as_ref().unwrap().queries;
        assert!(portable.iter().take(facts.len()).map(|row| row.recompile_on_execution).eq(facts));
        let rejoined = checked.into_draft().unwrap();
        assert_eq!(serde_json::to_value(rejoined.workload.unwrap().queries).unwrap(), expected);
    }

    #[test]
    fn stale_format_and_wrong_snapshot_or_companion_owner_are_refused() {
        let draft = demo();
        let mut wire = serde_json::to_value(&draft).unwrap();
        wire["format"] = serde_json::Value::from(64);
        assert!(serde_json::from_value::<Snapshot>(wire).is_err());
        let checked = Snapshot::try_from(draft).unwrap();
        let mut foreign = checked.native.clone();
        foreign.owner = culprit_portable_roster::engine_ids::SQLITE;
        assert!(Snapshot::from_parts(checked.base.clone(), foreign).is_err());

        let mut dangling = checked.native;
        dangling.workload.queries.insert(usize::MAX, crate::QueryNative::default());
        assert!(Snapshot::from_parts(checked.base, dangling).is_err());
    }

    #[test]
    fn plans_with_the_same_owner_and_operator_id_cannot_swap_native_companions() {
        use culprit_mssql_portable::plan::{MssqlPlanFacts, page_server_io::PlanPageServerIo};
        use culprit_portable_roster::AnyNativePlan;

        for plan_id in [None, Some("shared-plan-id".to_owned())] {
            let mut draft: SnapshotDraft =
                serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
            let rows = &mut draft.workload.as_mut().unwrap().queries;
            for (index, query) in rows[..2].iter_mut().enumerate() {
                let mut portable = crate::plan::plan_fixture(culprit_portable_roster::engine_ids::MSSQL);
                portable.statement = Some(format!("SELECT {index}"));
                let facts = MssqlPlanFacts {
                    page_server_io: BTreeMap::from([(
                        portable.root.id,
                        PlanPageServerIo {
                            threads_observed: 1,
                            reads: Some((index + 1).to_string()),
                            read_aheads: Some("0".into()),
                            lob_reads: Some("0".into()),
                            lob_read_aheads: Some("0".into()),
                            issues: vec![],
                        },
                    )]),
                    ..Default::default()
                };
                query.plan_id = plan_id.clone();
                query.plan = Some(Plan::from_parts(portable, Some(AnyNativePlan::Mssql(Box::new(facts)))).unwrap());
            }
            let checked = Snapshot::try_from(draft).unwrap();
            for position in 0..2 {
                let plan = checked.plan_at(position, WorkloadPlanSlot::Direct).unwrap().unwrap();
                let Some(AnyNativePlan::Mssql(facts)) = plan.native() else { panic!("native companion") };
                assert_eq!(facts.page_server_io[&plan.root.id].reads, Some((position + 1).to_string()));
            }

            let mut native = checked.native.clone();
            let first = native.workload.queries.get_mut(&0).unwrap().direct_plan.take();
            let second = std::mem::replace(&mut native.workload.queries.get_mut(&1).unwrap().direct_plan, first);
            native.workload.queries.get_mut(&0).unwrap().direct_plan = second;
            assert!(Snapshot::from_parts(checked.base.clone(), native).is_err());

            let mut fields = checked.base.into_fields();
            let (first, rest) = fields.workload.as_mut().unwrap().queries.split_at_mut(1);
            std::mem::swap(&mut first[0].plan, &mut rest[0].plan);
            let base = SnapshotBase::assemble(fields, culprit_model::Coverage::default()).unwrap();
            assert!(Snapshot::from_parts(base, checked.native).is_err());
        }
    }

    #[test]
    fn native_labels_cannot_reclassify_a_snapshot_or_statement_wait() {
        let mut draft = demo();
        let wait = crate::WaitStat {
            mechanism: None,
            category: "LWLock".into(),
            wait_type: None,
            wait_ms: Some(12.5),
            tasks: Some(1.0),
        };
        draft.waits = vec![wait.clone()];
        draft.workload.as_mut().unwrap().queries[0].waits = vec![wait];
        let checked = Snapshot::try_from(draft).unwrap();
        for conflicting in ["Lock", "unclassified-native-wait"] {
            let mut snapshot = checked.native.clone();
            snapshot.wait_categories.insert(0, conflicting.into());
            assert!(Snapshot::from_parts(checked.base.clone(), snapshot).is_err());
            let mut statement = checked.native.clone();
            statement.workload.queries.get_mut(&0).unwrap().wait_categories.insert(0, conflicting.into());
            assert!(Snapshot::from_parts(checked.base.clone(), statement).is_err());
        }
    }

    #[test]
    fn split_waits_classifies_recorded_engine_labels_into_snapshot_base_and_preserves_wire_spellings() {
        use culprit_model::waits::WaitClass;

        let mut draft = demo();
        let wait = |category: &str| crate::WaitStat {
            mechanism: None,
            category: category.into(),
            wait_type: Some("native-wait".into()),
            wait_ms: Some(12.5),
            tasks: Some(1.0),
        };
        let cases = [
            ("Lock", Some(WaitClass::Lock)),
            ("Table IO", Some(WaitClass::Rows)),
            ("Buffer IO", Some(WaitClass::Io)),
            ("LWLock", Some(WaitClass::Latch)),
            ("Tran Log IO", Some(WaitClass::Log)),
            ("Worker Thread", Some(WaitClass::Workers)),
            ("Client", Some(WaitClass::Network)),
            ("CustomNativeWait", None),
        ];
        draft.waits = cases.iter().map(|(label, _)| wait(label)).collect();
        draft.workload.as_mut().unwrap().queries[0].waits = cases.iter().map(|(label, _)| wait(label)).collect();

        let checked = Snapshot::try_from(draft).unwrap();
        let base_waits: Vec<Option<WaitClass>> = checked.base().fields().waits.iter().map(|w| w.category).collect();
        let query_waits: Vec<Option<WaitClass>> =
            checked.base().fields().workload.as_ref().unwrap().queries[0].waits.iter().map(|w| w.category).collect();
        let expected_classes: Vec<Option<WaitClass>> = cases.iter().map(|(_, class)| *class).collect();
        assert_eq!(base_waits, expected_classes);
        assert_eq!(query_waits, expected_classes);

        let rejoined = checked.into_draft().unwrap();
        let expected_labels: Vec<&str> = cases.iter().map(|(label, _)| *label).collect();
        assert_eq!(rejoined.waits.iter().map(|w| w.category.as_str()).collect::<Vec<_>>(), expected_labels);
        assert_eq!(
            rejoined.workload.as_ref().unwrap().queries[0]
                .waits
                .iter()
                .map(|w| w.category.as_str())
                .collect::<Vec<_>>(),
            expected_labels
        );
    }
}
