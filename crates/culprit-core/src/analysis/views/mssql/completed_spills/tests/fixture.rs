use super::{CollectionDescription, CompletedSpillEvidence, CompletedSpillRecord, SourceObservation, TelemetryRecord};
use crate::telemetry::NativeDataset;
use crate::telemetry::{
    CachedRuntimeRead, ObjectDefinitionFact, ObjectDefinitionRecord, SnapshotDataset, StateSnapshotDescription,
};
use culprit_model::Counter;
use culprit_model::coverage::SourceOutcome;
use culprit_model::identity::{CaptureRevision, SharedResourceIdentity, SharedResourceKind};
use culprit_model::time::SourceContinuity;
use culprit_model::{
    CaptureIdentity,
    coverage::StateSourceCoverage,
    identity::NativeIdentity,
    plan::{DefinitionPayload, PayloadUnavailable, digest},
    workload::StatementOrigin,
};
use culprit_mssql::plan_cache::runtime::read::{CachedRuntimeReadOrigin, cached_statement_read_id};
use culprit_mssql::plan_cache::runtime::spills_report::CompletedSpillReport;
use culprit_mssql::plan_cache::runtime::{
    CachedCounterDistribution, CachedStatementContext, CachedStatementIdentity, CachedStatementRuntime,
};
use culprit_mssql::plan_cache::{
    definitions::{MssqlCachedDefinition, MssqlCachedPayload},
    runtime::CachedRuntimeMetric,
};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::DiagnosticEvidenceRef;
use culprit_protocol::SourcePartition;
use std::collections::BTreeMap;

pub(crate) struct Evidence {
    pub read_id: String,
    pub source: CollectionDescription,
    pub records: Vec<TelemetryRecord>,
    pub references: Vec<DiagnosticEvidenceRef>,
    pub sources: Vec<SourceOutcome>,
    pub complete: bool,
}
impl Evidence {
    pub fn runtime(pages: Option<u64>) -> Self {
        let mut counters = CachedRuntimeMetric::ALL
            .into_iter()
            .filter(|metric| metric.is_required())
            .map(|metric| (metric, distribution(17)))
            .collect::<BTreeMap<_, _>>();
        if let Some(pages) = pages {
            counters.insert(CachedRuntimeMetric::SpilledPages, distribution(pages));
        }
        let point = CachedStatementRuntime {
            context: context(),
            query_plan_hash: Some("0x0123456789ABCDEF".into()),
            executions: Some(Counter::new(17)),
            counters,
            last_execution_without_offset: Some("1900-01-01T00:00:00.003".into()),
            reset: culprit_model::time::ResetMarker::Unknown,
        };
        let row = TelemetryRecord::Operational(crate::Observation::sample(
            "native-cache",
            point.context.identity.row_name().unwrap().into_text(),
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                crate::facts::MssqlFact::MssqlCachedRuntime(Box::new(point)),
            )),
        ));
        Self::new(SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedRuntime)), vec![row])
    }
    pub fn definition() -> Self {
        let raw = "SELECT amount FROM dbo.orders WHERE id=9264";
        let point = MssqlCachedDefinition {
            context: context(),
            query_plan_hash: Some("0x0123456789ABCDEF".into()),
            statement: MssqlCachedPayload {
                source_utf16_bytes: Some(Counter::new(raw.encode_utf16().count() as u64 * 2)),
                native_sha256: Some(digest(raw.as_bytes()).into()),
                payload: {
                    let engine_id = culprit_portable_roster::engine_ids::MSSQL;
                    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
                    let owner = roster.require(&engine_id).unwrap();
                    culprit_model::plan::DefinitionPayload::sql_with_grammar(raw, owner.grammar())
                },
            },
            estimated_plan: MssqlCachedPayload {
                source_utf16_bytes: None,
                native_sha256: None,
                payload: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
            },
            module_parameters: None,
            current_type_schema: None,
            relational_input_proof: None,
        };
        Self::new(
            SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedDefinitions)),
            vec![TelemetryRecord::ObjectDefinition(
                ObjectDefinitionRecord::new(
                    "native-cache".into(),
                    ObjectDefinitionFact::Engine(crate::facts::EngineFact::Mssql(
                        crate::facts::MssqlFact::MssqlCachedDefinition(Box::new(point)),
                    )),
                )
                .unwrap(),
            )],
        )
    }
    fn new(dataset: SnapshotDataset, records: Vec<TelemetryRecord>) -> Self {
        let mut database = culprit_model::identity::DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::MSSQL,
            "db",
            "fixture.invalid",
            1433,
            None,
        );
        database.incarnation = Some("native-database-incarnation".into());
        let source = CollectionDescription {
            target: database.into(),
            source: "fixture-reader".into(),
            continuity: SourceContinuity::Unverified,
            partition: SourcePartition::InstanceLocal {
                member: Some(SharedResourceIdentity {
                    engine: culprit_portable_roster::engine_ids::MSSQL,
                    kind: SharedResourceKind::Instance,
                    namespace: NativeIdentity::new("native-namespace"),
                    native: NativeIdentity::new("native-member"),
                }),
                epoch: Some("native-process".into()),
            },
            observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
                dataset,
                observed_from: "2020-01-01T12:00:00Z".into(),
                observed_until: "2020-01-01T12:00:01Z".into(),
                records: records.len() as u32,
                sources: vec![StateSourceCoverage::collected("native-cache".into(), records.len() as u32)],
            }),
        };
        let mut result =
            Self { read_id: String::new(), source, records, references: vec![], sources: vec![], complete: true };
        result.refresh();
        result
    }
    pub fn refresh(&mut self) {
        let snapshot = self.source.observation.snapshot().unwrap();
        let sequence = if snapshot.dataset == SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedRuntime))
        {
            "1"
        } else {
            "2"
        };
        let capture = CaptureIdentity {
            observation_id: digest(sequence.as_bytes())[..32].into(),
            revision: Some(CaptureRevision {
                outbox_id: "a".repeat(32),
                owner_epoch: "1".into(),
                sequence: sequence.into(),
            }),
        };
        self.read_id = cached_statement_read_id(&capture).unwrap();
        self.references = self
            .records
            .iter()
            .enumerate()
            .map(|(index, record)| {
                let row = {
                    let source: &crate::telemetry::CollectionDescription = &self.source;
                    let roster = culprit_portable_roster::builtin_subset(&[source.target.engine()]).unwrap();
                    let owner = roster.require(&source.target.engine()).unwrap();
                    crate::telemetry::ExportedRecord::new_in(source, &capture, record.clone(), owner)
                }
                .unwrap();
                DiagnosticEvidenceRef::from_export(&self.source, &digest(b"original-manifest"), &row, index as u32)
                    .unwrap()
            })
            .collect();
        self.sources = snapshot
            .sources
            .iter()
            .map(|source| SourceOutcome {
                source: culprit_model::SourceId::parse(&source.source).unwrap(),
                state: source.state,
                reason: None,
            })
            .collect();
    }
    pub fn runtime_read(&self) -> CachedRuntimeRead {
        let observations = self
            .records
            .iter()
            .map(|record| match record {
                TelemetryRecord::Operational(row) => row.clone(),
                _ => panic!("runtime fixture contains a native cache observation"),
            })
            .collect();
        CachedRuntimeRead {
            origin: CachedRuntimeReadOrigin::NativeRead { read_id: self.read_id.clone() },
            description: self.source.clone(),
            observations,
            read_complete: self.complete,
            statements: Default::default(),
        }
    }
    pub fn rows(&self) -> Vec<CompletedSpillRecord<'_>> {
        self.references
            .iter()
            .zip(&self.records)
            .map(|(reference, record)| CompletedSpillRecord::captured(reference.clone(), record).unwrap())
            .collect()
    }
    pub fn view<'a>(&'a self, rows: &'a [CompletedSpillRecord<'a>]) -> CompletedSpillEvidence<'a> {
        CompletedSpillEvidence {
            read_id: self.read_id.clone(),
            source: &self.source,
            rows: rows.to_vec(),
            sources: self.sources.clone(),
            read_complete: self.complete,
        }
    }
    pub fn change_definition(&mut self, change: impl FnOnce(&mut MssqlCachedDefinition)) {
        let TelemetryRecord::ObjectDefinition(row) = &self.records[0] else { panic!() };
        let mut fact = row.fact.clone();
        let ObjectDefinitionFact::Engine(crate::facts::EngineFact::Mssql(
            crate::facts::MssqlFact::MssqlCachedDefinition(point),
        )) = &mut fact
        else {
            panic!()
        };
        change(point);
        self.records[0] =
            TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord::new(row.source.clone(), fact).unwrap());
        self.refresh();
    }
}
fn context() -> CachedStatementContext {
    CachedStatementContext {
        identity: CachedStatementIdentity {
            twin: 0,
            plan_handle: "0xaabbccdd".into(),
            sql_handle: "0xeeff0011".into(),
            statement_start_bytes: 0,
            statement_end_bytes: -1,
            created_without_offset: "2020-01-01T11:00:00.003".into(),
            plan_generation: "2".into(),
        },
        database_id: 7,
        query_hash: Some("0x0123456789ABCDEF".into()),
        origin: StatementOrigin::Application,
        monitoring_template_id: None,
        source_text_bytes: None,
        source_text_complete: false,
    }
}
fn distribution(value: u64) -> CachedCounterDistribution {
    CachedCounterDistribution {
        total: Counter::new(value),
        last: Counter::new(value),
        minimum: Counter::new(0),
        maximum: Counter::new(value),
    }
}

pub(super) fn report(runtime: &Evidence, definitions: Option<&Evidence>) -> CompletedSpillReport {
    let rows = runtime.rows();
    let definition_rows = definitions.map(Evidence::rows);
    runtime
        .view(&rows)
        .explain(definitions.zip(definition_rows.as_ref()).map(|(input, rows)| input.view(rows)))
        .unwrap()
}
