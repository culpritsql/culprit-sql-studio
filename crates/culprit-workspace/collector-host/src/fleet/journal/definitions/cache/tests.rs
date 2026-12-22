use super::*;
use culprit_model::plan::{DefinitionPayload, digest};
use culprit_protocol::query_definitions::hydration::{BodyKind, ObservedBody};

fn entry(id: u32) -> ObservedBody {
    ObservedBody {
        version: BodyVersion {
            kind: BodyKind::Plan,
            native_id: id.to_string(),
            identity: digest(&id.to_be_bytes()),
            digest: digest(&id.to_le_bytes()),
            source_bytes: 4096,
        },
        body: DefinitionBody::Plan(DefinitionPayload::from_redacted_text(format!("<ShowPlanXML Id='{id}'/>"))),
    }
}

fn read(id: u32) -> BodyRead {
    let observation = entry(id);
    BodyRead { requested: observation.version.clone(), observed: Some(observation) }
}

fn counts(db: &Connection) -> (u32, u32) {
    db.query_row("SELECT entries,bytes FROM definition_cache_size", [], |row| Ok((row.get(0)?, row.get(1)?))).unwrap()
}

fn fixture() -> Connection {
    let mut db = Connection::open_in_memory().unwrap();
    install(&db).unwrap();
    let tx = db.transaction().unwrap();
    store(&tx, "scope", (0..=EVICTION_BATCH).map(read).collect()).unwrap();
    tx.commit().unwrap();
    db
}

#[test]
fn least_recently_used_revisions_expire_by_byte_and_count_and_remain_misses() {
    for cap_bytes in [false, true] {
        let db = fixture();
        let (size, bytes) = counts(&db);
        assert_eq!(size, EVICTION_BATCH + 1);
        db.execute("UPDATE definition_cache SET last_used=0", []).unwrap();
        let recent = entry(0);
        let old = entry(1);
        assert_eq!(lookup(&db, "scope", std::slice::from_ref(&recent.version)).unwrap(), [Some(recent.body.clone())]);
        if cap_bytes {
            evict(&db, bytes - 1, size).unwrap();
        } else {
            evict(&db, bytes, size - 1).unwrap();
        }
        let (remaining, stored) = counts(&db);
        assert_eq!(remaining, 1);
        assert!(stored > 0 && stored < bytes);
        assert_eq!(lookup(&db, "scope", &[recent.version, old.version]).unwrap(), [Some(recent.body), None]);
    }
}

#[test]
fn a_mismatched_body_or_revision_is_never_reusable_and_rollback_preserves_the_previous_cache() {
    let mut db = fixture();
    let before = counts(&db);
    let tx = db.transaction().unwrap();
    store(&tx, "scope", vec![read(0), read(900)]).unwrap();
    tx.rollback().unwrap();
    assert_eq!(counts(&db), before);
    let original = entry(0);
    db.execute("UPDATE definition_cache SET checksum='wrong' WHERE revision=?1", [&original.version.digest]).unwrap();
    assert_eq!(lookup(&db, "scope", &[original.version, entry(900).version]).unwrap(), [None, None]);
    assert_eq!(counts(&db).0, before.0 - 1);
    assert_eq!(lookup(&db, "scope", &[entry(1).version]).unwrap(), [Some(entry(1).body)]);
}
