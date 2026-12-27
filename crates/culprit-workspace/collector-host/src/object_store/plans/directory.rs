//! Only a writer needs the directory. Reading a committed plan uses the immutable pack address in the row.
//! Full buckets stay sealed. Later entries use one more digit of their digest without relocating any old plan.
use super::*;
use culprit_evidence::delivery::object_store::read_json;

const BODIES_PER_BUCKET: usize = 4096;
const MAX_BUCKET_BYTES: usize = BODIES_PER_BUCKET * 192;

type Locations = BTreeMap<String, BodyLocation>;
type Bodies = BTreeMap<String, Vec<u8>>;

#[derive(Default)]
struct Bucket {
    etag: Option<String>,
    entries: Locations,
}

impl Bucket {
    async fn load(transport: &dyn ObjectReadTransport, path: &str, prefix: &str) -> Result<Self> {
        let Some((entries, etag)) = read_json::<Locations>(transport, path, MAX_BUCKET_BYTES).await? else {
            return Ok(Self::default());
        };
        if entries.len() > BODIES_PER_BUCKET
            || entries.iter().any(|(hash, body)| !valid_digest(hash) || !hash.starts_with(prefix) || !body.valid())
        {
            return Err(locate_error!(integrity(), "delivery.plan_directory.contents"));
        }
        Ok(Self { etag: Some(etag), entries })
    }

    async fn save(self, transport: &dyn ObjectTransport, path: &str) -> Result<()> {
        let condition = self.etag.as_deref().map_or(WriteCondition::Absent, WriteCondition::Matches);
        match transport.put(path, encode(&self.entries, MAX_BUCKET_BYTES)?, condition).await? {
            ObjectWrite::Written(_) => Ok(()),
            // Another writer filled the bucket. A fresh staging attempt can reuse its locations.
            ObjectWrite::ConditionNotMet => {
                Err(locate_error!(DeliveryProblem::NotReady.error(), "delivery.plan_directory.changed"))
            }
        }
    }
}

/// A batch can span several buckets. Keep only the one being consulted and the positions this page needs.
pub(super) async fn store<P: RecoveryPolicy>(
    store: &ObjectRecoveryStore<P>,
    scope: &str,
    bodies: Bodies,
) -> Result<Locations> {
    let mut locations = Locations::new();
    let mut pending = Vec::new();
    if !bodies.is_empty() {
        pending.push((String::new(), bodies));
    }
    while let Some((prefix, requested)) = pending.pop() {
        let path = format!("plan-directory/{scope}/bucket{prefix}.json");
        let mut bucket = Bucket::load(&*store.transport, &path, &prefix).await?;
        let mut additions = Bodies::new();
        let mut children = BTreeMap::<String, Bodies>::new();
        for (hash, text) in requested {
            if let Some(body) = bucket.entries.get(&hash) {
                locations.insert(hash, body.clone());
            } else if bucket.entries.len() + additions.len() < BODIES_PER_BUCKET {
                additions.insert(hash, text);
            } else {
                let child = hash.get(..prefix.len() + 1).ok_or_else(|| locate_error!(integrity()))?;
                children.entry(child.to_owned()).or_default().insert(hash, text);
            }
        }
        if !additions.is_empty() {
            let added = write_pack(store, scope, additions).await?;
            bucket.entries.extend(added.clone());
            bucket.save(&*store.transport, &path).await?;
            locations.extend(added);
        }
        pending.extend(children);
    }
    Ok(locations)
}

async fn write_pack<P: RecoveryPolicy>(
    store: &ObjectRecoveryStore<P>,
    scope: &str,
    bodies: Bodies,
) -> Result<Locations> {
    let mut bytes = Vec::new();
    let mut positions = Vec::with_capacity(bodies.len());
    for (hash, text) in bodies {
        positions.push((hash, bytes.len() as u32, text.len() as u32));
        bytes.extend_from_slice(&text);
    }
    let compressed = compress(&bytes)?;
    let pack = digest(&compressed);
    store.immutable(&pack_key(scope, &pack), compressed).await?;
    Ok(positions
        .into_iter()
        .map(|(hash, start, length)| (hash, BodyLocation { pack: pack.clone(), start, length }))
        .collect())
}
