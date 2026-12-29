//! Physical warehouse writes. Recovery and publication policy stay with the delivery host.
use super::{ProjectionCatalog, answer::lacking, read_store::AnalyticalReadStore};
use crate::delivery::recovery::RangeProof;
use async_trait::async_trait;
use culprit_model::{Result, error_detail::DeliveryProblem, locate_error};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeMap, path::Path, sync::Arc};

/// A store's write registration shares its kind with the corresponding read registration.
pub trait StoreWriteProvider: Send + Sync {
    fn name(&self) -> &'static str;
    fn deployment_assets(&self, replicated: bool) -> Result<StoreDeployment>;
}

pub struct StoreDeployment {
    pub document: serde_json::Value,
    pub script: String,
}

impl StoreDeployment {
    pub fn from_assets(assets: &impl Serialize, script: String) -> Result<Self> {
        let document = serde_json::to_value(assets)
            .map_err(|_| culprit_model::Error::internal(culprit_model::t!("collection.manifest_failed")))?;
        Ok(Self { document, script })
    }
}

/// The store owns decoding and validation of its write configuration.
pub trait StoreWriteOptions {
    fn configure_target(
        &self,
        credentials: Arc<dyn culprit_protocol::CredentialResolver>,
        validation: Arc<dyn crate::delivery::object_store::transport::ObjectTransport>,
    ) -> Result<Box<dyn StoreWriteDestination>>;
}

/// A configured write target can be inspected before any delivery session is opened.
pub trait StoreWriteDestination: Send + Sync {
    /// What an operator calls this kind of warehouse.
    fn store(&self) -> &'static str;
    fn destination(&self) -> &str;
    fn schema_digest(&self) -> &str;
    /// The pause before accepted rows are looked for, and between two looks. None keeps the delivery host's own.
    fn visibility_check_ms(&self) -> Option<u32> {
        None
    }
    /// How long after sending even the slowest rows are normally there. From then on they are looked for more often. Zero
    /// is for a store that answers a write only when its rows can be read.
    fn visibility_expected_ms(&self) -> Option<u32> {
        None
    }
    fn visibility_timeout_ms(&self) -> Option<u32> {
        None
    }
    fn staging_scope(&self) -> Option<&str> {
        None
    }
    fn open(self: Box<Self>) -> Result<OpenedStore>;
}

pub struct OpenedStore {
    pub store: Arc<dyn AnalyticalStore>,
    pub indexes: super::indexes::ProjectionIndexWriter,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DeliveryAttempt {
    pub id: String,
    pub ordinal: u32,
}
impl DeliveryAttempt {
    pub fn validate(&self) -> Result<()> {
        if self.ordinal == 0 || self.id.len() != 32 || !self.id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(locate_error!(DeliveryProblem::Integrity.error(), "delivery.attempt.identity_shape"));
        }
        Ok(())
    }
    pub fn new(ordinal: u32) -> Result<Self> {
        if ordinal == 0 {
            return Err(locate_error!(DeliveryProblem::NotReady.error()));
        }
        Ok(Self { id: culprit_admission::durable_fs::random_id()?, ordinal })
    }
}
/// What is known about a write that was sent. When the destination proves that it stored nothing, the write is an
/// error with the destination's reason instead, and is sent again later.
#[derive(Clone, Debug)]
pub enum Submission {
    Accepted,
    Unknown,
}
/// A prepared batch whose owner keeps its file alive through transport.
pub trait BatchUpload: Send + Sync {
    fn path(&self) -> &Path;
    fn table(&self) -> &str;
    fn batch_id(&self) -> &str;
    fn bytes(&self) -> u64;
    fn sha256(&self) -> &str;
}

/// The name and the type of each column, by table.
pub type TableColumns = BTreeMap<String, BTreeMap<String, String>>;

fn pairs(columns: &BTreeMap<String, String>) -> impl Iterator<Item = (&str, &str)> {
    columns.iter().map(|(name, kind)| (name.as_str(), kind.as_str()))
}

/// The declaration that also prints the schema.
pub fn declared_columns(catalog: &dyn ProjectionCatalog) -> TableColumns {
    let tables = catalog.streams().into_iter().map(|(_, table)| table).chain([catalog.publication()]);
    let columns = |table: &dyn super::RowProjection| {
        let sent = table.columns().iter().map(|column| (column.name.clone(), table.column_type(column)));
        let filled = table.filled_by_the_warehouse().iter().map(|(name, kind)| ((*name).into(), (*kind).into()));
        sent.chain(filled).collect()
    };
    tables.map(|table| (table.table().into(), columns(table))).collect()
}

/// From rows of a table's name, one of its columns and that one's type. None if a row holds anything else.
pub fn columns_by_table(rows: &[Vec<Value>]) -> Option<TableColumns> {
    let mut tables = TableColumns::new();
    for row in rows {
        let [table, column, kind] = row.as_slice() else { return None };
        tables.entry(table.as_str()?.into()).or_default().insert(column.as_str()?.into(), kind.as_str()?.into());
    }
    Some(tables)
}

/// Native warehouse operations. Implementations own wire/query details; no lifecycle or receipt policy is delegated.
#[async_trait]
pub trait AnalyticalStore: AnalyticalReadStore {
    async fn dispatch(
        &self,
        range: &dyn RangeProof,
        attempt: &DeliveryAttempt,
        batch: Arc<dyn BatchUpload>,
    ) -> Result<Submission>;
    async fn publish(&self, range: &dyn RangeProof, attempt: &DeliveryAttempt, id: &str, bytes: Vec<u8>) -> Result<()>;
    /// What the warehouse shows now, in one read. A table that isn't there has no entry.
    async fn table_columns(&self) -> Result<TableColumns>;
    /// As `Table` or `Table.Column (type)`. A column with another type is missing too.
    async fn missing_columns(&self) -> Result<Vec<String>> {
        let found = self.table_columns().await?;
        let mut missing = Vec::new();
        for (table, columns) in declared_columns(self.catalog().as_ref()) {
            match found.get(&table) {
                Some(found) => missing
                    .extend(lacking(pairs(&columns), pairs(found)).iter().map(|column| format!("{table}.{column}"))),
                None => missing.push(table),
            }
        }
        Ok(missing)
    }
}
