use super::{
    TypedRecoveryReader,
    state::CommitIndex,
    transport::{ObjectRead, ObjectReadTransport},
};
use crate::delivery::{
    contract::Contract,
    evidence::{StreamAdvance, range_id_for},
    range::{RangeDomain, RangeManifest},
    recovery::{CommittedRange, RangeProof},
};
use async_trait::async_trait;
use culprit_model::{CaptureIdentity, CaptureRevision, Result, plan::digest};
use culprit_protocol::{CapturedRange, ReferenceCoverage, TelemetryRange, TelemetryStream};
use std::{io::Cursor, sync::Arc};

#[derive(Clone, Debug, PartialEq)]
struct TestDomain;

impl RangeDomain for TestDomain {
    type Source = String;
    type Investigation = ();
    type ReadMetrics = ();

    fn streams(_: &Self::Source) -> &[TelemetryStream] {
        &[]
    }

    fn source_is_complete(source: &Self::Source) -> bool {
        source == "source"
    }

    fn target(_: &Self::Source) -> Option<&culprit_protocol::CollectionTarget> {
        None
    }

    fn logical_source_id(source: &Self::Source) -> Result<String> {
        Ok(Self::captured_range(source)?.scope_id)
    }

    fn captured_range(_: &Self::Source) -> Result<CapturedRange> {
        Ok(CapturedRange { scope_id: "c".repeat(64), range: TelemetryRange::Current })
    }

    fn validate_investigation(_: &Self::Source, _: &Self::Investigation) -> Result<()> {
        Ok(())
    }

    fn read_work_is_settled(_: &Self::ReadMetrics) -> bool {
        true
    }

    fn file_feed_advance(_: &Self::Source) -> Result<Option<StreamAdvance>> {
        Ok(None)
    }
}

struct ManifestObject {
    key: String,
    bytes: Vec<u8>,
}

#[async_trait]
impl ObjectReadTransport for ManifestObject {
    async fn get(&self, key: &str) -> Result<Option<ObjectRead>> {
        Ok((key == self.key).then(|| ObjectRead {
            etag: "etag".into(),
            bytes: self.bytes.len() as u64,
            body: Box::pin(Cursor::new(self.bytes.clone())),
        }))
    }
}

#[tokio::test]
async fn typed_recovery_authenticates_the_manifest_bytes_before_decoding() {
    let contract = Contract::new("pipeline".into(), "shard".into(), "store".into(), "0".repeat(64)).unwrap();
    let capture = CaptureIdentity {
        observation_id: "observation".into(),
        revision: Some(CaptureRevision { outbox_id: "outbox".into(), owner_epoch: "1".into(), sequence: "2".into() }),
    };
    let range = RangeManifest::<TestDomain> {
        range_id: range_id_for(&contract, &capture).unwrap(),
        capture_manifest_sha256: "1".repeat(64),
        capture,
        contract,
        investigation: None,
        partial: None,
        source: "source".into(),
        reference_coverage: ReferenceCoverage { integrity_complete: true, complete: true, ..Default::default() },
        collected_from: "2020-01-01T00:00:00Z".into(),
        collected_until: "2020-01-01T00:00:01Z".into(),
        source_queries: 0,
        read_metrics: None,
        batches: Vec::new(),
        advances: Vec::new(),
    };
    let wire = serde_json::to_vec(&range).unwrap();
    let mut index = CommitIndex {
        store_id: "2".repeat(64),
        order: 1,
        range_id: range.range_id.clone(),
        manifest_digest: range.digest().unwrap(),
        high_sequence: 2,
        previous: None,
    };
    let reader = |index: &CommitIndex, bytes| {
        TypedRecoveryReader::<TestDomain>::from_namespace(
            Arc::new(ManifestObject { key: index.manifest_key(), bytes }),
            range.contract.clone(),
            index.store_id.clone(),
        )
        .unwrap()
    };
    let reopened = reader(&index, wire.clone()).manifest(&index).await.unwrap();
    assert_eq!(reopened, range);
    assert_eq!(serde_json::to_vec(&reopened).unwrap(), wire);
    assert_eq!(digest(&wire), index.manifest_digest);
    let committed =
        CommittedRange::acknowledged(Arc::new(reopened), index.store_id.clone(), index.manifest_digest.clone());
    let proof: &dyn RangeProof = &committed;
    assert_eq!(proof.contract(), &range.contract);
    assert_eq!(proof.range_id(), range.range_id);
    assert_eq!(proof.manifest_digest(), index.manifest_digest);
    assert!(proof.batches().is_empty());

    let invalid_json = b"{".to_vec();
    let error = reader(&index, invalid_json.clone()).manifest(&index).await.unwrap_err();
    assert_eq!(error.diagnostic().and_then(|d| d.locator_in_test()), Some("evidence.committed_manifest.digest"));

    index.manifest_digest = digest(&invalid_json);
    let error = reader(&index, invalid_json).manifest(&index).await.unwrap_err();
    assert_eq!(error.diagnostic().and_then(|d| d.locator_in_test()), Some("evidence.committed_manifest.header_json"));
    let mut contract = serde_json::to_value(&range.contract).unwrap();
    contract["export_format"] = serde_json::json!(92);
    let header = serde_json::to_vec(&serde_json::json!({ "contract": contract })).unwrap();
    index.manifest_digest = digest(&header);
    let error = reader(&index, header).manifest(&index).await.unwrap_err();
    assert_eq!(
        error.detail,
        Some(culprit_model::ErrorDetail::Delivery(culprit_model::error_detail::DeliveryProblem::UnsupportedSchema))
    );
}
