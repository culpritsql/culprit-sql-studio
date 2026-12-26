use super::*;
use culprit_check_kit::test_support::{assert_reports, findings};
use culprit_model::{Counter, finding::Finding};

fn damaged(page_id: u32, damage: PageDamage, at: &str) -> SuspectPage {
    SuspectPage { file_id: 1, page_id, damage, last_reported_time_without_offset: at.into() }
}

fn found(pages: Vec<SuspectPage>, all: u64) -> Vec<Finding> {
    let row = SuspectPageRow {
        database: "orders".into(),
        native_database_id: 7,
        database_writable: Some(true),
        active_rows: Counter::new(all),
        retained_rows: Counter::new(all + 5),
        last_reported_time_without_offset: None,
        pages,
    };
    let fixture = crate::tests::healthy().admit();
    findings(&fixture, &DamagedPagesDiagnosis(fixture.contributed(Some(&row))))
}

#[test]
fn a_damaged_page_is_named_with_its_kind_and_its_time() {
    let one = found(vec![damaged(118, PageDamage::BadChecksum, "2026-10-10T09:31:07.123")], 1);
    assert_eq!(one[0].title, "orders has a damaged page");
    assert!(one[0].summary.contains("1:118 (wrong checksum, 2026-10-10 09:31)."), "{}", one[0].summary);
    assert!(!one[0].summary.contains("more"), "{}", one[0].summary);
    assert!(one[0].fix.as_ref().unwrap().summary.contains("DBCC CHECKDB"));
    assert_reports("damaged-pages:orders", Severity::High, one);

    let kinds = vec![
        damaged(7, PageDamage::ReadFailed, "2026-10-10T09:31:07"),
        damaged(8, PageDamage::TornPage, "2026-10-09T01:00:00"),
    ];
    let several = &found(kinds, 14)[0];
    assert_eq!(several.title, "orders has 14 damaged pages");
    let named = "1:7 (couldn't be read, 2026-10-10 09:31) and 1:8 (only partly written, 2026-10-09 01:00)";
    assert!(several.summary.contains(named), "{}", several.summary);
    assert!(several.summary.contains("12 more"), "{}", several.summary);
}

/// Those are in the list that SQL Server keeps, but nobody has to do anything about them.
#[test]
fn a_page_that_was_restored_or_repaired_is_no_finding() {
    assert!(found(Vec::new(), 0).is_empty());
    for event in [4, 5, 7] {
        assert_eq!(PageDamage::of_event(event), None);
    }
    let fixture = crate::tests::healthy().admit();
    assert!(findings(&fixture, &DamagedPagesDiagnosis(fixture.contributed(None))).is_empty(), "the read failed");
}
