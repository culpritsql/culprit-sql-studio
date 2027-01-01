//! Node qualification and counter provenance for YSQL catalog and plan-cache observations.
use super::{PLAN_CACHE, PageHeader, PageRow, PlanBody, RetainedPlanRow};
use crate::{
    capture_dataset::YugabyteCaptureDataset,
    catalog_scan::{NodeReads, OriginalRelation, archive::INDEX_READS},
    family::{settings::SettingRow, statement_texts::KnownStatement, statements::CapturedStatement},
    reads::{OwnRow, Whose, native::invalid, paged::Pages},
    statements::counter_member,
};
use culprit_model::{
    DatabaseIdentity, MeasurementScope, NativeIdentity, NativeQueryIdentity, ResetMarker, Result,
    catalog::{CatalogEvidence, NativeCatalogDefinition},
    native_counters::{CounterNature, CounterUnit, NativeCounterSample, NativeCounterSet},
    plan::DefinitionPayload,
    runtime_measurement::MeasurementValue,
};
use culprit_protocol::{
    CatalogDefinitionKind, DatasetFields, NativeReadContext, PagedSnapshotDescription, ShownStatements,
    SourcePartition, StatementCounterBlock, StatementCounterSample, StatementPopulation,
    query_definitions::{
        DefinitionSource, NativeDefinitionIdentity, NativeRetainedPlan, PlanDefinition, QueryDefinition,
    },
    settings::SettingObservation,
};
use std::collections::BTreeMap;

impl PageHeader {
    pub fn target(&self) -> &DatabaseIdentity {
        &self.target
    }

    pub fn execution(&self) -> Option<&NativeReadContext> {
        self.execution.as_ref()
    }

    /// The tables are those of the whole database, whichever node listed them. A list that only YugabyteDB has counts as one
    /// of the database too: its source names the node, and so does each row that belongs to one.
    pub fn partition(&self) -> &SourcePartition {
        match (self.read.dataset, self.read.pages.whose(), self.execution()) {
            (DatasetFields::Native(_), ..) => &SourcePartition::Target,
            (_, Whose::Node, Some(node)) => &node.partition,
            _ => &SourcePartition::Target,
        }
    }

    pub fn snapshot<D>(
        &self,
        place: impl FnOnce(YugabyteCaptureDataset) -> D,
    ) -> PagedSnapshotDescription<DatasetFields<D>> {
        PagedSnapshotDescription {
            dataset: self.read.dataset.map_native(place),
            observed_from: self.observed_from.clone(),
            sources: vec![self.native_source().into()],
        }
    }

    pub fn native_source(&self) -> &'static str {
        self.read.source()
    }

    pub fn source(&self) -> String {
        match self.read.pages {
            Pages::Counters | Pages::Definitions => self.read.source().into(),
            Pages::List(_) => self.read.source_on(&self.node),
        }
    }

    fn reads(&self, dataset: DatasetFields<YugabyteCaptureDataset>) -> bool {
        self.read.dataset == dataset
    }

    fn owns_query(&self, identity: &NativeQueryIdentity) -> bool {
        identity.qualifiers.get("database_oid") == Some(&self.database_oid.to_string())
            && identity.qualifiers.get("node") == Some(&self.node)
    }

    pub fn counters(&self, block: Box<StatementCounterBlock>) -> Result<Box<StatementCounterBlock>> {
        let owned = |sample: &StatementCounterSample| {
            self.owns_query(&sample.identity)
                && sample.scope == MeasurementScope::Node
                && sample.member.is_some()
                && sample.member == counter_member(&sample.identity)
        };
        if !self.reads(DatasetFields::StatementCounters) || !block.samples.iter().all(owned) {
            return Err(invalid());
        }
        Ok(block)
    }

    pub fn population(&self, all: Box<StatementPopulation>) -> Result<Box<StatementPopulation>> {
        if !self.reads(DatasetFields::StatementCounters) || all.scope != MeasurementScope::Node {
            return Err(invalid());
        }
        Ok(all)
    }

    /// The SQL that goes with the counters of this read. The session that showed it can have been on another node: they all
    /// count a statement by the same ID.
    pub fn shown(&self, known: Vec<KnownStatement>, source: &impl DefinitionSource) -> Result<ShownStatements> {
        if !self.reads(DatasetFields::StatementCounters) || !known.iter().all(|known| self.owns_query(known.identity()))
        {
            return Err(invalid());
        }
        let definitions = known.into_iter().map(|known| known.bind(source)).collect::<Result<_>>()?;
        Ok(ShownStatements { scope: MeasurementScope::Node, definitions })
    }

    pub fn statement(&self, original: CapturedStatement, source: &impl DefinitionSource) -> Result<QueryDefinition> {
        let identity = original.identity();
        if !self.reads(DatasetFields::StatementDefinitions)
            || !self.owns_query(identity)
            || counter_member(identity).is_none()
            || !identity
                .qualifiers
                .keys()
                .all(|field| matches!(field.as_str(), "database_oid" | "userid" | "toplevel" | "node"))
        {
            return Err(invalid());
        }
        original.bind(source, self.max_sql_bytes, self.owner.grammar())
    }

    pub fn setting(&self, row: SettingRow) -> Result<SettingObservation> {
        if !self.reads(DatasetFields::Settings) {
            return Err(invalid());
        }
        row.into_observation(Some(&self.node))
    }

    /// A row of a dataset that only YugabyteDB has.
    pub fn own(&self, row: OwnRow) -> Result<OwnRow> {
        if self.reads(DatasetFields::Native(row.dataset())) { Ok(row) } else { Err(invalid()) }
    }

    pub fn catalog(&self, row: PageRow) -> Result<CatalogEvidence> {
        let (mut catalog, counters) = match (self.read.dataset, row) {
            (dataset, PageRow::Catalog(kind, row)) if dataset == kind.into() => {
                let definition = row.bind(kind, &self.database_oid.to_string())?;
                (definition, (kind == CatalogDefinitionKind::Statistics).then(Vec::new))
            }
            (dataset, PageRow::Relation(row))
                if matches!(
                    (dataset, row.relation),
                    (DatasetFields::Tables, OriginalRelation::Table)
                        | (DatasetFields::Indexes, OriginalRelation::Index)
                ) =>
            {
                let definition = NativeCatalogDefinition {
                    identity: row.identity,
                    object_type: row.relation.object_type().into(),
                    properties: row.properties,
                    definition: None,
                    predicate: None,
                    digests: row.digests,
                };
                (definition, Some(measurements(row.estimate, row.reads)))
            }
            _ => return Err(invalid()),
        };
        if catalog.identity.qualifiers.get("database_oid") != Some(&self.database_oid.to_string())
            || catalog.identity.qualifiers.get("node").is_some_and(|node| node != &self.node)
        {
            return Err(invalid());
        }
        catalog.identity.qualifiers.insert("node".into(), self.node.clone());
        Ok(match counters {
            Some(counters) => catalog.measured(MeasurementScope::Node, counters),
            None => CatalogEvidence::Definition(Box::new(catalog)),
        })
    }
}

pub(crate) fn measurements(estimate: Option<f64>, reads: Option<NodeReads>) -> Vec<NativeCounterSample> {
    let reads = reads.map(|reads| NativeCounterSample {
        nature: CounterNature::Cumulative,
        reset: reads.since.map_or(ResetMarker::Unknown, ResetMarker::At),
        ..NativeCounterSample::gauge(
            INDEX_READS,
            reads.count,
            CounterUnit::Count,
            MeasurementScope::Node,
            "pg_stat_user_indexes",
            "idx_scan",
        )
    });
    estimate
        .into_iter()
        .map(|value| NativeCounterSample {
            value: MeasurementValue::Real(value),
            ..NativeCounterSample::gauge(
                "estimated-rows",
                0,
                CounterUnit::Count,
                MeasurementScope::Node,
                "pg_class",
                "reltuples",
            )
        })
        .chain(reads)
        .collect()
}

impl PageHeader {
    pub fn retained(&self, row: RetainedPlanRow, source: &impl DefinitionSource) -> Result<NativeRetainedPlan> {
        if !self.reads(DatasetFields::RetainedPlans)
            || !self.owns_query(&row.identity.query)
            || row.identity.qualifiers.get("node") != Some(&self.node)
        {
            return Err(invalid());
        }
        let id = row.identity.definition_id(source)?;
        let policy = self.owner.plan_policy();
        let plan = match row.body {
            PlanBody::Observed(text) => {
                culprit_plans::redact::redact_native_definition(&text, policy.plan_profile(), policy.grammar())
            }
            PlanBody::Unavailable(reason) => DefinitionPayload::Unavailable { reason },
        };
        let counters = NativeCounterSet {
            ratios: Vec::new(),
            ratio_gaps: Vec::new(),
            identity: NativeIdentity::new(&id).qualified("node", &self.node),
            scope: MeasurementScope::Node,
            counters: row.counters,
            properties: BTreeMap::from([("cache-lifetime".into(), "independent".into())]),
        };
        Ok(NativeRetainedPlan {
            definition: PlanDefinition {
                id,
                identity: row.identity,
                query_definition_id: None,
                engine_version: Some(self.version.clone()),
                native_properties: BTreeMap::from([("cache".into(), PLAN_CACHE.into())]),
                source_text_bytes: row.bytes.map(|bytes| bytes.to_string()),
                plan,
            },
            counters,
            first_used: row.first_used,
            last_used: row.last_used,
        })
    }
}
