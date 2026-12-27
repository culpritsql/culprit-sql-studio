use super::*;
use crate::delivery::{
    object_store::{
        transport::{ObjectRead, ObjectReadTransport},
        validate_payload,
    },
    recovery::PayloadObject,
};
use async_trait::async_trait;
use culprit_model::plan::digest;
use culprit_protocol::TelemetryStream;
use std::{
    collections::BTreeMap,
    io::Cursor,
    sync::{Arc, Mutex},
};
use tokio::io::AsyncReadExt;

#[test]
fn the_batch_address_binds_the_original_digest_to_its_stream_and_scope() {
    let hash = digest(b"body");
    let key = |stream, scope| PayloadObject::batch_key(stream, scope, &hash);
    let plan = key(TelemetryStream::PlanDefinitions, "db");
    let other = key(TelemetryStream::PlanDefinitions, "other");
    let plain = key(TelemetryStream::QueryDefinitions, "db");
    assert_ne!(plan, other);
    assert_eq!(plain, format!("payloads/{hash}.ndjson"));
    let mut batch = PayloadObject { object: plan.clone(), sha256: hash.clone(), bytes: 4 };
    let scope = batch.plan_scope().unwrap().to_owned();
    assert!(culprit_model::valid_digest(&scope));
    validate_payload(&batch).unwrap();
    for invalid in [
        plan.replace(&scope, ".."),
        plan.replace(&hash, &digest(b"changed")),
        format!("{plan}.extra"),
        format!("payloads/{hash}.json"),
    ] {
        batch.object = invalid;
        assert!(batch.plan_scope().is_none());
        assert!(validate_payload(&batch).is_err());
    }
    batch.object = plain;
    assert!(batch.plan_scope().is_none());
    validate_payload(&batch).unwrap();
}

#[test]
fn a_location_never_borrows_a_prefix_or_overflows_its_pack() {
    let mut body =
        BodyLocation { pack: PlanPack { digest: digest(b"pack").into(), generation: 0 }, start: 2, length: 3 };
    assert_eq!(body.text(b"__abc!").unwrap(), b"abc");
    assert!(body.text(b"__ab").is_err());
    body.start = MAX_RECORD_BYTES as u32 - 3;
    assert!(body.valid());
    for (start, length) in [(0, 0), (MAX_RECORD_BYTES as u32 - 2, 3), (u32::MAX, u32::MAX)] {
        body.start = start;
        body.length = length;
        assert!(body.text(b"abc").is_err());
    }
    body.start = 0;
    body.length = 1;
    body.pack.digest = "..".into();
    assert!(!body.valid());
}

#[test]
fn only_one_complete_nonempty_bounded_zlib_stream_is_admitted() {
    let encode_unchecked = |data: &[u8]| {
        let mut writer = ZlibEncoder::new(Vec::new(), Compression::fast());
        writer.write_all(data).unwrap();
        writer.finish().unwrap()
    };
    assert!(compress(b"").is_err());
    assert!(expand(&encode_unchecked(b"")).is_err());
    let mut bytes = vec![b'x'; MAX_RECORD_BYTES];
    let mut zlib = compress(&bytes).unwrap();
    assert_eq!(expand(&zlib).unwrap(), bytes);
    assert!(expand(&zlib[..zlib.len() - 1]).is_err());
    zlib.push(0);
    assert!(expand(&zlib).is_err());
    zlib[0] = 0;
    assert!(expand(&zlib).is_err());
    bytes.push(b'y');
    assert!(compress(&bytes).is_err());
    assert!(expand(&encode_unchecked(&bytes)).is_err());
}

#[derive(Default)]
struct Objects {
    contents: BTreeMap<String, Vec<u8>>,
    reads: Mutex<Vec<String>>,
}

#[async_trait]
impl ObjectReadTransport for Objects {
    async fn get(&self, key: &str) -> Result<Option<ObjectRead>> {
        self.reads.lock().unwrap().push(key.to_owned());
        Ok(self.contents.get(key).map(|data| ObjectRead {
            body: Box::pin(Cursor::new(data.clone())),
            etag: digest(data),
            bytes: data.len() as u64,
        }))
    }
}

impl Objects {
    fn page(&mut self, lines: &[PlanLine]) -> String {
        let data = serde_json::to_vec(lines).unwrap();
        let hash = digest(&data);
        self.contents.insert(page_key("db", &hash), data);
        hash
    }

    fn store(&mut self, body: &[u8]) -> BodyLocation {
        let data = compress(body).unwrap();
        let pack = PlanPack { digest: digest(&data).into(), generation: 0 };
        self.contents.insert(pack.key("db"), data);
        BodyLocation { pack, start: 0, length: body.len() as u32 }
    }

    fn index(mut self, pages: Vec<String>, bytes: u64) -> (Arc<Self>, PayloadObject) {
        let batch = PayloadObject { object: "index".into(), sha256: digest(b"row"), bytes };
        self.contents.insert(
            batch.object.clone(),
            serde_json::to_vec(&PlanBatch { pages: pages.into_iter().map(Into::into).collect() }).unwrap(),
        );
        (Arc::new(self), batch)
    }

    async fn read(self, pages: Vec<String>, bytes: u64) -> Result<(Vec<u8>, Vec<String>)> {
        let (objects, batch) = self.index(pages, bytes);
        let mut stream = open(objects.clone(), "db", &batch).await?;
        let mut output = Vec::new();
        stream.read_to_end(&mut output).await.map_err(|error| {
            crate::delivery::object::recovery_read_error(error, culprit_model::error_detail::DeliveryProblem::Storage)
        })?;
        Ok((output, objects.reads.lock().unwrap().clone()))
    }
}

fn line(body: Option<BodyLocation>) -> PlanLine {
    PlanLine { prefix: "x".into(), body, suffix: "\n".into() }
}

#[tokio::test]
async fn verifies_pages_order_length_digest_and_newlines_before_reporting_eof() {
    let mut objects = Objects::default();
    let first = objects.page(&[line(None)]);
    let body = objects.store(b"firstsecond");
    let second = objects.page(&[line(Some(BodyLocation { start: 5, length: 6, ..body }))]);
    let (bytes, reads) = objects.read(vec![first, second], 10).await.unwrap();
    assert_eq!(bytes, b"x\nxsecond\n");
    assert_eq!(reads.len(), 4);
    for size in [1, 3] {
        let mut objects = Objects::default();
        let page = objects.page(&[line(None)]);
        assert!(objects.read(vec![page], size).await.is_err());
    }
    let mut objects = Objects::default();
    let page = objects.page(&[line(None)]);
    objects
        .contents
        .insert(page_key("db", &page), serde_json::to_vec(&[PlanLine { prefix: "y".into(), ..line(None) }]).unwrap());
    assert!(objects.read(vec![page], 2).await.is_err());
    let mut objects = Objects::default();
    let page = objects.page(&[PlanLine { suffix: "!".into(), ..line(None) }]);
    assert!(objects.read(vec![page], 2).await.is_err());
}

#[tokio::test]
async fn a_missing_invalid_or_excessive_reference_fails_closed() {
    // A one-GiB range with at most 100,000 rows must fit even when every other page is underfilled.
    const WORST_CASE_PAGES: usize = 1_122;
    let (objects, batch) = Objects::default().index(vec![digest(b"page"); WORST_CASE_PAGES], 2);
    assert!(open(objects, "db", &batch).await.is_ok());
    for pages in [vec![], vec!["../other".into()], vec![digest(b"page"); WORST_CASE_PAGES + 1]] {
        let (objects, batch) = Objects::default().index(pages, 2);
        assert!(open(objects.clone(), "db", &batch).await.is_err());
        assert_eq!(*objects.reads.lock().unwrap(), ["index"]);
    }
    assert!(Objects::default().read(vec![digest(b"absent")], 2).await.is_err());
    for count in [0, 2_049] {
        let mut objects = Objects::default();
        let rows: Vec<_> = (0..count).map(|_| line(None)).collect();
        let page = objects.page(&rows);
        assert!(objects.read(vec![page], (count * 2) as u64).await.is_err());
    }
    let mut objects = Objects::default();
    let page = objects.page(&(0..2048).map(|_| line(None)).collect::<Vec<_>>());
    assert!(objects.read(vec![page; 49], 49 * 2048 * 2).await.is_err());
    let mut objects = Objects::default();
    let page = objects.page(&[PlanLine { prefix: "x".repeat(MAX_RECORD_BYTES), ..line(None) }]);
    assert!(objects.read(vec![page], MAX_RECORD_BYTES as u64 + 1).await.is_err());
    let mut objects = Objects::default();
    let page = objects.page(&[line(Some(BodyLocation {
        pack: PlanPack { digest: "..".into(), generation: 0 },
        start: 0,
        length: 1,
    }))]);
    assert!(objects.read(vec![page], 3).await.is_err());
}

#[tokio::test]
async fn recent_packs_are_shared_across_pages_and_evicted_by_bytes_and_count() {
    for (size, distinct) in [(1, 17), (530_000, 16)] {
        let mut objects = Objects::default();
        let bodies: Vec<_> = (0..distinct).map(|id| objects.store(&vec![id; size])).collect();
        let pages: Vec<_> = bodies
            .iter()
            .chain([&bodies[1], &bodies[0]])
            .map(|body| objects.page(&[line(Some(body.clone()))]))
            .collect();
        let count = pages.len();
        let (_, reads) = objects.read(pages, (count * (size + 2)) as u64).await.unwrap();
        let packs = reads.iter().filter(|key| key.starts_with("plan-bodies/")).count();
        assert_eq!(packs, count - 1);
    }
}

#[tokio::test]
async fn a_page_larger_than_one_escaped_record_with_references_is_refused_before_download() {
    // At most twice one eight-MiB record and 256 bytes per row for the references.
    let object = ObjectRead {
        etag: "etag".into(),
        bytes: 16 * 1024 * 1024 + 2048 * 256 + 1,
        body: Box::pin(tokio::io::empty()),
    };
    let refused = super::super::read_bytes(object, MAX_PAGE_BYTES).await.unwrap_err();
    assert_eq!(refused.diagnostic().and_then(|it| it.locator_in_test()), Some("evidence.recovery_object.size"));
}
