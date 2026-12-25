//! Preserve the resource reported with the request; page/object lookup is a separate bounded operation.
use crate::activity::waits::is_lock_wait_type;
use culprit_model::NativeIdentity;
use culprit_model::wait_resources::{ObservedWaitResource, WaitResourceKind};
use std::borrow::Cow;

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
    let resource = match kind {
        WaitResourceKind::DataLock => without_application_name(resource),
        WaitResourceKind::MemoryPage | WaitResourceKind::PageIo => Some(Cow::Borrowed(resource)),
    };
    let native = resource
        .map(|id| NativeIdentity::new(id).qualified("source", "sys.dm_exec_requests.wait_resource"))
        .map(|native| ObservedWaitResource { kind, native });
    native.into_iter().collect()
}

/// `APPLICATION: 5:0:[name]:(hash)`. The name is a value that the application passed to sp_getapplock, so it's customer
/// data like any other parameter. The hash is enough to tell two locks apart.
fn without_application_name(resource: &str) -> Option<Cow<'_, str>> {
    if !resource.starts_with("APPLICATION:") {
        return Some(Cow::Borrowed(resource));
    }
    let (owner, _) = resource.split_once('[')?;
    let (_, hash) = resource.rsplit_once("]:(")?;
    Some(Cow::Owned(format!("{owner}({hash}")))
}

#[cfg(test)]
mod tests {
    use super::identify;
    use culprit_model::wait_resources::WaitResourceKind::{self, DataLock, MemoryPage, PageIo};

    fn one(wait: &str, resource: &str) -> Option<(WaitResourceKind, String)> {
        let mut found = identify(Some(wait), Some(resource));
        assert!(found.len() <= 1);
        found.pop().map(|resource| {
            assert!(resource.is_valid());
            (resource.kind, resource.native.id)
        })
    }

    #[test]
    fn a_lock_wait_keeps_what_it_waits_for_as_a_page_wait_does() {
        for (wait, resource, kind) in [
            ("LCK_M_U", "KEY: 5:72057594043432960 (8194443284a0)", DataLock),
            ("LCK_M_X", "RID: 5:1:104:3", DataLock),
            ("LCK_M_IX", "PAGE: 5:1:104", DataLock),
            ("LCK_M_SCH_M", "OBJECT: 5:245575913:0", DataLock),
            ("PAGELATCH_EX", "5:1:104", MemoryPage),
            ("PAGEIOLATCH_SH", "5:1:104", PageIo),
        ] {
            assert_eq!(one(wait, resource), Some((kind, resource.into())), "{wait}");
        }
        assert_eq!(one("LCK_M_IX", " PAGE: 5:1:104 "), Some((DataLock, "PAGE: 5:1:104".into())));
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
            assert_eq!(one("LCK_M_X", &resource), Some((DataLock, "APPLICATION: 5:0:(8dc3a1f2)".into())), "{name}");
        }
        assert_eq!(one("LCK_M_X", "APPLICATION: 5:0:[account 4711"), None);
        assert_eq!(one("LCK_M_X", "APPLICATION: account 4711"), None);
    }
}
