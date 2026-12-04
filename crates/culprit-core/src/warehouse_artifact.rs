//! Explicit archive detail from returned original references, never a native login or arbitrary path.
pub use culprit_protocol::{
    MAX_WAREHOUSE_ARTIFACT_CHUNK_CHARS, MAX_WAREHOUSE_ARTIFACT_PAYLOADS, MAX_WAREHOUSE_ARTIFACT_RECORDS,
    MAX_WAREHOUSE_ARTIFACT_REFERENCES, WarehouseArtifactGap, WarehouseArtifactQuery, WarehouseArtifactScope,
    WarehouseArtifactText, WarehouseArtifactTextCursor, WarehouseArtifactTextRead,
};

pub type WarehouseArtifactRecord = culprit_protocol::WarehouseArtifactRecord<crate::Plan>;
pub type WarehouseArtifactReport = culprit_protocol::WarehouseArtifactReport<crate::Plan>;
pub type WarehouseDefinitionArtifact = culprit_protocol::WarehouseDefinitionArtifact<crate::Plan>;
