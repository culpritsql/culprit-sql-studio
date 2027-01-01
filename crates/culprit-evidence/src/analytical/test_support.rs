//! Engine-free transport and analytical projection doubles.
mod capture;
#[cfg(test)]
mod diagnosis;
#[cfg(test)]
pub(crate) use diagnosis::diagnosis;
pub mod delivered;
mod fleet_candidates;
mod incident_candidates;
mod projection;
pub mod read_only;
pub mod retained;
mod window_analyses;
mod window_arrival;
mod window_parts;
pub use capture::{FixtureDomain, FixtureRecovery, FixtureRow, FixtureSource};
pub use fleet_candidates::fleet_candidates;
pub use incident_candidates::incident_candidates;
pub use projection::JsonProjection;
pub use window_analyses::window_analyses;
pub use window_arrival::window_arrival;
pub use window_parts::window_parts;

use crate::{
    analytical::{catalog::LogicalCatalog, ranked_answers::AnalysisRules},
    delivery::{
        contract::Contract,
        object_store::transport::{
            FileUpload, ObjectRead, ObjectReadTransport, ObjectTransport, ObjectWrite, WriteCondition,
        },
    },
};
use async_trait::async_trait;
use culprit_model::{ComponentVersion, Result};
use std::{collections::BTreeMap, sync::Mutex};

/// Identity used to replay the saved delivery captures across schema and preparation changes.
pub fn replay_contract(catalog: &LogicalCatalog) -> Contract {
    Contract::new("pipeline".into(), "shard-0".into(), "logical:delivered-again".into(), catalog.digest().into())
        .unwrap()
}

#[test]
fn replay_contract_matches_the_committed_delivery_columns() {
    let columns = include_str!("../../../../tests/support/delivered-columns.txt");
    let contract = replay_contract(&LogicalCatalog::new().unwrap());
    assert_eq!(contract.id().unwrap(), columns.lines().next().unwrap(), "review the saved delivery replay");
}

/// The rules of a reader that made none of the analyses it finds.
pub fn reader_rules() -> AnalysisRules {
    let analyzer = ComponentVersion::package("culprit-checks", "1.0.0", None);
    AnalysisRules { analyzer, version: "rules of the reader".into() }
}

#[derive(Default)]
pub struct Blobs {
    pub objects: Mutex<BTreeMap<String, Vec<u8>>>,
    pub uploads: Mutex<Vec<String>>,
}
#[async_trait]
impl ObjectTransport for Blobs {
    async fn put(&self, key: &str, bytes: Vec<u8>, condition: WriteCondition<'_>) -> Result<ObjectWrite> {
        assert!(matches!(condition, WriteCondition::Absent));
        let mut objects = self.objects.lock().unwrap();
        if objects.contains_key(key) {
            return Ok(ObjectWrite::ConditionNotMet);
        }
        objects.insert(key.into(), bytes);
        Ok(ObjectWrite::Written(None))
    }
    async fn put_file(&self, key: &str, upload: FileUpload) -> Result<ObjectWrite> {
        self.uploads.lock().unwrap().push(key.into());
        let bytes = upload.bytes();
        let mut body = Vec::new();
        std::io::Read::read_to_end(&mut upload.into_reader()?, &mut body).unwrap();
        assert_eq!(body.len() as u64, bytes);
        self.put(key, body, WriteCondition::Absent).await
    }
}
#[async_trait]
impl ObjectReadTransport for Blobs {
    fn native_reads_settled(&self) -> bool {
        true
    }
    async fn get(&self, key: &str) -> Result<Option<ObjectRead>> {
        Ok(self.objects.lock().unwrap().get(key).cloned().map(|bytes| ObjectRead {
            etag: "fixture".into(),
            bytes: bytes.len() as u64,
            body: Box::pin(std::io::Cursor::new(bytes)),
        }))
    }
}
