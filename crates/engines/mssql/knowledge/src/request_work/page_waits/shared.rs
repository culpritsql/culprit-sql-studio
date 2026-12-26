//! What the sessions of one poll wait for together.
use super::{
    PageWaitAddress,
    busy_page::{PageContent, TEMPDB},
};
use culprit_model::{
    LocalizedText,
    cause::CauseSubject,
    i18n::MessageValue,
    message,
    wait_resources::{ObservedWaitResource, SharedThing, WaitResourceKind},
};

/// Only a page in memory. Sessions that wait for the same page to be read wait for storage. A lock belongs to a table,
/// and a poll doesn't say to which.
pub fn shared_thing(resource: &ObservedWaitResource) -> Option<SharedThing> {
    if resource.kind != WaitResourceKind::MemoryPage {
        return None;
    }
    let PageWaitAddress { database_id, file_id, page_id } =
        PageWaitAddress::parse_sql_server_resource(&resource.native.id)?;
    let address = format!("{database_id}:{file_id}:{page_id}");
    let page = MessageValue::name(&address);
    let in_tempdb = database_id == TEMPDB;
    let name = if in_tempdb {
        message!("view.page_waits.shared.tempdb", page = page)
    } else {
        message!("view.page_waits.shared.database", page = page)
    };
    let content = PageContent::by_number(&address);
    let about = content.map_or_else(|| message!("view.page_waits.shared.unknown"), |content| content.explain());
    Some(SharedThing {
        subject: CauseSubject::Shared { resource: address },
        name: LocalizedText::new(name),
        about: Some(LocalizedText::new(about)),
        advice: content.and_then(|content| content.advice()).map(LocalizedText::new),
        of_the_server: in_tempdb,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::NativeIdentity;

    fn shared(kind: WaitResourceKind, native: &str) -> Option<SharedThing> {
        shared_thing(&ObservedWaitResource { kind, native: NativeIdentity::new(native) })
    }

    fn page(native: &str) -> SharedThing {
        shared(WaitResourceKind::MemoryPage, native).unwrap()
    }

    #[test]
    fn a_page_of_tempdb_belongs_to_the_server_and_any_other_to_its_database() {
        let tempdb = page("2:1:122");
        assert_eq!((tempdb.name.text(), tempdb.of_the_server), ("page 2:1:122 of tempdb", true));
        let own = page("7:1:122");
        assert_eq!((own.name.text(), own.of_the_server), ("page 7:1:122", false));
        assert_ne!(tempdb.subject, own.subject);
        for mut name in [tempdb.name, own.name] {
            let whole = name.text().to_owned();
            assert!(name.share(culprit_mssql_portable::PROFILE.grammar()), "a finding about it has no title otherwise");
            assert_eq!(name.text(), whole);
        }
    }

    #[test]
    fn a_page_keeps_its_name_whatever_the_server_adds_to_it() {
        let details = " (LATCH 0x00000001D5F4D398: Class: BUFFER KP: 0 SH: 0 UP: 0 EX: 1 DT: 0 Sublatch: 0 HasWaiters: 1 \
                       Task: 0x00000001D5F4D398 AnyReleasor: 1)";
        assert_eq!(page(&format!("2:1:122{details}")), page("2:1:122"));
    }

    #[test]
    fn it_says_what_a_page_is_for_or_which_right_it_takes_to_find_out() {
        let about = |native: &str| page(native).about.unwrap().text().to_owned();
        assert!(about("2:1:8088").contains("It is a PFS page"), "{}", about("2:1:8088"));
        assert!(about("2:1:122").contains("VIEW SERVER PERFORMANCE STATE"), "{}", about("2:1:122"));
    }

    #[test]
    fn more_files_help_only_where_the_page_says_so() {
        let advice = |native: &str| page(native).advice.map(|advice| advice.text().to_owned());
        assert!(advice("2:1:8088").unwrap().contains("tempdb data files"));
        assert_eq!((advice("2:1:122"), advice("7:1:8088")), (None, None));
    }

    #[test]
    fn storage_and_locks_are_no_shared_page() {
        assert_eq!(shared(WaitResourceKind::PageIo, "2:1:122"), None);
        assert_eq!(shared(WaitResourceKind::DataLock, "KEY: 7:72057594043170816 (8194443284a0)"), None);
        assert_eq!(shared(WaitResourceKind::MemoryPage, "nothing like a page"), None);
    }
}
