//! Preserve the resource reported with the request; page/object lookup is a separate bounded operation.
use crate::activity::waits::is_lock_wait_type;
use culprit_model::NativeIdentity;
use culprit_model::wait_resources::{ObservedWaitResource, VALUE_HASH, WaitResourceKind};

pub fn identify(wait_type: Option<&str>, resource: Option<&str>) -> Vec<ObservedWaitResource> {
    let kind = match wait_type {
        Some(wait) if wait.starts_with("PAGELATCH_") => WaitResourceKind::MemoryPage,
        Some(wait) if wait.starts_with("PAGEIOLATCH_") => WaitResourceKind::PageIo,
        Some(wait) if is_lock_wait_type(wait) => WaitResourceKind::DataLock,
        _ => return vec![],
    };
    let Some(resource) = resource.map(str::trim).filter(|value| !value.is_empty()) else {
        return vec![];
    };
    let Some((name, hash)) = (match kind {
        WaitResourceKind::DataLock => name_and_hash(resource),
        WaitResourceKind::MemoryPage | WaitResourceKind::PageIo => Some((resource, None)),
    }) else {
        return vec![];
    };
    let mut native = NativeIdentity::new(name).qualified("source", "sys.dm_exec_requests.wait_resource");
    if let Some(hash) = hash {
        native = native.qualified(VALUE_HASH, hash);
    }
    vec![ObservedWaitResource { kind, native }]
}

/// The name as the server writes it, except that the lock of an application has only the hash.
pub(super) fn server_name(resource: &ObservedWaitResource) -> String {
    let name = &resource.native.id;
    match resource.native.qualifiers.get(VALUE_HASH) {
        Some(hash) => format!("{name} ({hash})"),
        None => name.clone(),
    }
}

/// `KEY: 5:72057594043432960 (hash)`, or `APPLICATION: 5:0:[name]:(hash)`. The name of an application's lock is a value that
/// the application passed to sp_getapplock, so it's customer data like any other parameter and is dropped here.
fn name_and_hash(resource: &str) -> Option<(&str, Option<&str>)> {
    if resource.starts_with("APPLICATION:") {
        let (owner, _) = resource.split_once(":[")?;
        let hash = resource.strip_suffix(')')?.rsplit_once("]:(")?.1;
        return Some((owner, Some(hash).filter(|hash| !hash.is_empty())));
    }
    let row = resource.strip_suffix(')').and_then(|rest| rest.rsplit_once(" (")).filter(|(_, hash)| !hash.is_empty());
    Some(row.map_or((resource, None), |(name, hash)| (name, Some(hash))))
}

#[cfg(test)]
mod tests {
    use super::{identify, server_name};
    use culprit_model::wait_resources::{
        VALUE_HASH,
        WaitResourceKind::{self, DataLock, MemoryPage, PageIo},
    };

    /// Its kind, its name and the hash of a value, if the server says one.
    fn one(wait: &str, resource: &str) -> Option<(WaitResourceKind, String, Option<String>)> {
        let mut found = identify(Some(wait), Some(resource));
        assert!(found.len() <= 1);
        found.pop().map(|mut resource| {
            assert!(resource.is_valid());
            let hash = resource.native.qualifiers.get(VALUE_HASH).cloned();
            resource.hide_value();
            (resource.kind, server_name(&resource), hash)
        })
    }

    #[test]
    fn a_lock_wait_keeps_what_it_waits_for_as_a_page_wait_does() {
        for (wait, resource, kind) in [
            ("LCK_M_X", "RID: 5:1:104:3", DataLock),
            ("LCK_M_IX", "PAGE: 5:1:104", DataLock),
            ("LCK_M_SCH_M", "OBJECT: 5:245575913:0", DataLock),
            ("LCK_M_SCH_S", "METADATA: database_id = 5 STATS(object_id = 77)", DataLock),
            ("PAGELATCH_EX", "5:1:104", MemoryPage),
            ("PAGEIOLATCH_SH", "5:1:104", PageIo),
        ] {
            assert_eq!(one(wait, resource), Some((kind, resource.into(), None)), "{wait}");
        }
        assert_eq!(one("LCK_M_IX", " PAGE: 5:1:104 "), Some((DataLock, "PAGE: 5:1:104".into(), None)));
    }

    #[test]
    fn the_hash_of_a_locked_rows_key_has_a_place_of_its_own_and_the_server_still_gets_the_whole_name() {
        for name in ["KEY: 5:72057594043432960", "XACT: 5:1251:0 KEY: 5:72057594043432960"] {
            let whole = format!("{name} (8194443284a0)");
            assert_eq!(one("LCK_M_U", &whole), Some((DataLock, name.into(), Some("8194443284a0".into()))));
            assert_eq!(server_name(&identify(Some("LCK_M_U"), Some(&whole))[0]), whole);
        }
        assert_eq!(one("LCK_M_U", "KEY: 5:1 ()"), Some((DataLock, "KEY: 5:1 ()".into(), None)));
    }

    #[test]
    fn a_wait_without_a_known_resource_names_none() {
        assert_eq!(one("CXPACKET", "exchangeEvent id=Pipe1"), None);
        assert_eq!(one("LCK_M_U", " "), None);
        assert!(identify(Some("LCK_M_U"), None).is_empty());
        assert!(identify(None, Some("KEY: 5:1 (a)")).is_empty());
    }

    #[test]
    fn an_application_lock_keeps_its_hash_and_never_its_name() {
        for name in ["account 4711", "a]:(b", "two\nlines", ""] {
            let resource = format!("APPLICATION: 5:0:[{name}]:(8dc3a1f2)");
            let hashed = Some((DataLock, "APPLICATION: 5:0".into(), Some("8dc3a1f2".into())));
            assert_eq!(one("LCK_M_X", &resource), hashed, "{name}");
        }
        assert_eq!(one("LCK_M_X", "APPLICATION: 5:0:[a]:()"), Some((DataLock, "APPLICATION: 5:0".into(), None)));
        assert_eq!(one("LCK_M_X", "APPLICATION: 5:0:[a]:(b"), None);
        assert_eq!(one("LCK_M_X", "APPLICATION: 5:0:[account 4711"), None);
        assert_eq!(one("LCK_M_X", "APPLICATION: account 4711"), None);
    }
}
