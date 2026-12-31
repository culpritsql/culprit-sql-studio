//! Read-only fixed native node populations. No physical-memory, application-data or instrumentation access.
//! https://learn.microsoft.com/en-us/sql/relational-databases/system-dynamic-management-objects/sys-dm-os-nodes-transact-sql
//! https://learn.microsoft.com/en-us/sql/relational-databases/system-dynamic-management-objects/sys-dm-os-memory-nodes-transact-sql
use crate::capture_recipes::{CaptureLimit, Reader, Selects};
use crate::dataset::{MssqlDataset, PlainSubject, SAMPLES, Unscoped, UnscopedRead};
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::reads::{
    Captures, CapturesOf, Cost, DeclaredRecipe, FillsDataset, OnStandby, OwnRead, ReadId, Recipe, Repeats,
    WithoutRights,
};
use crate::resources::native_fields::NativeFieldLayout;
use crate::resources::numa_nodes::{
    MSSQL_CPU_NODES_SOURCE, MSSQL_MEMORY_NODES_SOURCE, MssqlNumaNodeKind, MssqlNumaNodePoint, NumaNodeRead,
};
use crate::resources::processor_capture::ProcessorRead;
use crate::row::invalid_data;
use crate::safety::{Admission, DeclaredSql, Owner};
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use culprit_model::native_counters::NativeCounterSet;
use culprit_model::{Result, SharedResourceKind, derived_diagnosis::EvidenceUse};
use culprit_protocol::{CollectionStop, DatasetFields, RecipePurpose, recipes::RecipeSubject, saved_scan::ScanUse};
use std::collections::BTreeSet;

/// The processor nodes and the memory nodes of a server.
pub struct NumaNodes;

impl DeclaredRecipe for NumaNodes {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.numa-nodes"),
        version: 1,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Shared(SharedResourceKind::Instance)],
        editions: crate::platform::INSTANCE_RESOURCE_EDITIONS,
        rights: crate::rights::INSTANCE_STATE,
        without_rights: WithoutRights::Refused,
        parts: &[],
        limit: CaptureLimit::Inclusive(|caller| ProcessorRead::NumaNodes.budget(caller)),
        cost: Cost::Unmeasured("not measured yet"),
        repeats: Repeats::WhenAsked,
        on_standby: OnStandby::Answers,
        builtin_safety: false,
        measured_profile: false,
        sql: DeclaredSql { admission: Admission::State(&[Owner::Instance]), statements: |_, _| Ok(templates()) },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        use MssqlNumaNodeKind::{Cpu, Memory};
        // A server that shows every column, and one that shows only what each supported version has.
        let server = |every: bool| -> Answers {
            let layout = |kind| if every { fixture::layout(kind) } else { fixture::required_layout(kind) };
            let row = |kind| vec![if every { fixture::row(kind) } else { fixture::required_row(kind) }];
            vec![
                (&["OBJECT_ID(N'sys.dm_os_nodes')"], layout(Cpu)),
                (&["OBJECT_ID(N'sys.dm_os_memory_nodes')"], layout(Memory)),
                (&["FROM sys.dm_os_nodes"], row(Cpu)),
                (&["FROM sys.dm_os_memory_nodes"], row(Memory)),
            ]
        };
        vec![server(true), server(false)]
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "key": "online_scheduler_count", "value": { "value": "17" } })
    }
}

impl OwnRead for NumaNodes {
    const SELECTS: Selects = Selects::Dataset(DatasetFields::Native(MssqlDataset::NumaNodes));
    const SOURCES: &'static [&'static str] = &[MSSQL_CPU_NODES_SOURCE, MSSQL_MEMORY_NODES_SOURCE];
    const READER: Reader = Reader::Processors;
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

impl FillsDataset for NumaNodes {
    const CAPTURES: Captures<Self> = Captures {
        of: CapturesOf::THIS,
        streams: SAMPLES,
        plain_subject: PlainSubject::Any,
        complete_without_scope: true,
        unscoped: Unscoped::Always(UnscopedRead::Processor(ProcessorRead::NumaNodes)),
        answered_by: None,
        read_by: ScanUse::EvidenceOnly(EvidenceUse::Report),
    };
}

fn select_sql(kind: MssqlNumaNodeKind, columns: &NativeFieldLayout) -> String {
    format!("SELECT /* culprit */ TOP (@P1) {} FROM {} OPTION(MAXDOP 1)", columns.projection(), kind.object())
}

fn templates() -> Vec<String> {
    use crate::catalog::reads::native_counter_fields::inventory_sql;
    let of_kind = |kind: MssqlNumaNodeKind| {
        let [base, complete] = NativeFieldLayout::declared_layouts(kind.object(), kind.fields());
        [inventory_sql(kind.object(), kind.fields()), select_sql(kind, &base), select_sql(kind, &complete)]
    };
    MssqlNumaNodeKind::ALL.into_iter().flat_map(of_kind).collect()
}

pub async fn read<R: SqlServerSession>(
    reader: &mut R,
    kind: MssqlNumaNodeKind,
    limit: usize,
) -> Result<Vec<NativeCounterSet>> {
    if limit == 0 {
        return Err(CollectionStop::RowLimit.error());
    }
    let fields = crate::catalog::reads::native_counter_fields::read(reader, kind.object(), kind.fields()).await?;
    let query = select_sql(kind, &fields);
    let rows = reader
        .query(&query, vec![SqlParameter::Integer((limit + 1) as i64)], limit + 1)
        .await
        .map_err(ReadError::into_error)?;
    if rows.len() > limit {
        return Err(CollectionStop::RowLimit.error());
    }
    let mut identities = BTreeSet::new();
    let nodes = rows
        .iter()
        .map(|row| {
            let sample = fields.decode(row)?;
            let point = MssqlNumaNodePoint::from_sample(&sample)?;
            if point.kind() != kind || !identities.insert(sample.identity.clone()) {
                return Err(invalid_data());
            }
            Ok(sample)
        })
        .collect::<Result<Vec<_>>>();
    // This read explains a lack of memory, so the server doesn't reserve any to sort the nodes.
    let mut nodes = nodes?;
    nodes.sort_by_key(|node| node.identity.id.parse::<i16>().ok());
    Ok(nodes)
}

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
#[cfg(test)]
mod tests;
