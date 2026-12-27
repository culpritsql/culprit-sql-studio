//! Only a writer needs the directory. Reading a committed plan uses the immutable pack address in the row.
//! Full buckets send new bodies to a child using one more digit of each digest. Only damaged references change.
mod writers;
use super::*;
use culprit_evidence::delivery::object_store::read_object;
pub(in crate::object_store) use writers::ScopeWriters;

const BODIES_PER_BUCKET: usize = 4096;
const MAX_BUCKET_BYTES: usize = BODIES_PER_BUCKET * 224;

type Locations = BTreeMap<String, BodyLocation>;
type Bodies = BTreeMap<String, Vec<u8>>;

#[derive(Default)]
struct Bucket {
    etag: Option<String>,
    entries: Locations,
}

impl Bucket {
    async fn load(transport: &dyn ObjectReadTransport, path: &str, prefix: &str) -> Result<Self> {
        let Some((bytes, etag)) = read_object(transport, path, MAX_BUCKET_BYTES).await? else {
            return Ok(Self::default());
        };
        Ok(Self { etag: Some(etag), entries: Self::usable_entries(&bytes, prefix) })
    }

    /// The directory is a cache. Only a complete, bounded read with a valid ETag permits a repair.
    /// No committed interval depends on these hints. Immutable pages still have to verify on every read.
    fn usable_entries(bytes: &[u8], prefix: &str) -> Locations {
        let Ok(mut entries) = serde_json::from_slice::<Locations>(bytes) else {
            return Locations::new();
        };
        if entries.len() > BODIES_PER_BUCKET {
            return Locations::new();
        }
        entries.retain(|hash, body| valid_digest(hash) && hash.starts_with(prefix) && body.valid());
        entries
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

/// A directory hit is only a candidate until it agrees with the bytes from the current capture.
struct Candidate {
    hash: String,
    text: Vec<u8>,
    location: BodyLocation,
}

#[derive(Default)]
struct Lookup {
    hits: BTreeMap<PlanPack, Vec<Candidate>>,
    new: NewBodies,
    children: BTreeMap<String, Bodies>,
}

impl Bucket {
    fn partition(&self, prefix: &str, requested: Bodies) -> Result<Lookup> {
        let mut lookup = Lookup::default();
        for (hash, text) in requested {
            if let Some(location) = self.entries.get(&hash) {
                let hits = lookup.hits.entry(location.pack.clone()).or_default();
                hits.push(Candidate { hash, text, location: location.clone() });
            } else if self.entries.len() + lookup.new.bodies.len() < BODIES_PER_BUCKET {
                lookup.new.bodies.insert(hash, text);
            } else {
                let child = hash.get(..prefix.len() + 1).ok_or_else(|| locate_error!(integrity()))?;
                lookup.children.entry(child.to_owned()).or_default().insert(hash, text);
            }
        }
        Ok(lookup)
    }
}

impl Lookup {
    /// Read one pack at a time for every hit it can satisfy. An outage must propagate so that it cannot
    /// turn into permanent extra copies. A missing or damaged pack leaves the fresh inputs available.
    async fn verify_hits(
        &mut self,
        transport: &dyn ObjectReadTransport,
        scope: &str,
        locations: &mut Locations,
    ) -> Result<()> {
        for (pack, candidates) in std::mem::take(&mut self.hits) {
            let bytes = match pack.read(transport, scope).await {
                Ok(bytes) => Some(bytes),
                Err(error) if is_lost(&error) => None,
                Err(error) => return Err(error),
            };
            for Candidate { hash, text, location } in candidates {
                if bytes.as_deref().and_then(|bytes| location.text(bytes).ok()) == Some(text.as_slice()) {
                    locations.insert(hash, location);
                } else {
                    self.new.replace(hash, text, &pack)?;
                }
            }
        }
        Ok(())
    }
}

/// A batch can span several buckets. Keep only the one being consulted and the positions this page needs.
pub(super) async fn store<P: RecoveryPolicy>(
    store: &ObjectRecoveryStore<P>,
    scope: &str,
    bodies: Bodies,
) -> Result<Locations> {
    let mut locations = Locations::new();
    if bodies.is_empty() {
        return Ok(locations);
    }
    let _writer = store.plan_writers.acquire(scope).await;
    let mut pending = vec![(String::new(), bodies)];
    while let Some((prefix, requested)) = pending.pop() {
        let path = format!("plan-directory/{scope}/bucket{prefix}.json");
        let mut bucket = Bucket::load(&*store.transport, &path, &prefix).await?;
        let mut lookup = bucket.partition(&prefix, requested)?;
        lookup.verify_hits(&*store.transport, scope, &mut locations).await?;
        if !lookup.new.bodies.is_empty() {
            let added = lookup.new.publish(store, scope).await?;
            bucket.entries.extend(added.clone());
            bucket.save(&*store.transport, &path).await?;
            locations.extend(added);
        }
        pending.extend(lookup.children);
    }
    Ok(locations)
}

/// Only the bytes in the current capture can replace a bad directory hit. Leave earlier references
/// immutable, even when recompressing the same complete pack produces the same digest.
#[derive(Default)]
struct NewBodies {
    generation: u32,
    bodies: Bodies,
}

impl NewBodies {
    fn replace(&mut self, hash: String, text: Vec<u8>, old: &PlanPack) -> Result<()> {
        let next = old.generation.checked_add(1).ok_or_else(|| locate_error!(integrity()))?;
        self.generation = self.generation.max(next);
        self.bodies.insert(hash, text);
        Ok(())
    }

    async fn publish<P: RecoveryPolicy>(self, store: &ObjectRecoveryStore<P>, scope: &str) -> Result<Locations> {
        let mut bytes = Vec::new();
        let mut positions = Vec::with_capacity(self.bodies.len());
        for (hash, text) in self.bodies {
            positions.push((hash, bytes.len() as u32, text.len() as u32));
            bytes.extend_from_slice(&text);
        }
        let compressed = compress(&bytes)?;
        let pack = PlanPack { digest: digest(&compressed).into(), generation: self.generation };
        store.immutable(&pack.key(scope), compressed).await?;
        Ok(positions
            .into_iter()
            .map(|(hash, start, length)| (hash, BodyLocation { pack: pack.clone(), start, length }))
            .collect())
    }
}
