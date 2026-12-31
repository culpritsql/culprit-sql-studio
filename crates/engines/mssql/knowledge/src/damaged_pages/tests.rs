use super::{incident::DamagedData, *};
use crate::catalog::database_properties::DatabasePropertyCode;
use crate::{
    recorded_troubles::{RecordedCase as _, ShownByRow as _},
    suspect_pages::{PagesBeforeDatabase, SuspectPageSample},
};
use culprit_check_kit::test_support::{assert_reports, findings};
use culprit_model::{Counter, UtcInstant, finding::Finding};

fn damaged(page_id: u32, damage: PageDamage, at: &str) -> SuspectPage {
    SuspectPage { file_id: 1, page_id, damage, last_reported_time_without_offset: at.into(), minutes_ago: None }
}

fn listed(pages: Vec<SuspectPage>, all: u64) -> SuspectPageRow {
    SuspectPageRow {
        database: "orders".into(),
        native_database_id: 7,
        database_writable: Some(true),
        active_rows: Counter::new(all),
        retained_rows: Counter::new(all + 5),
        table_is_full: false,
        page_verify: None,
        last_good_checkdb_without_offset: None,
        before_database: None,
        last_reported_time_without_offset: None,
        pages,
    }
}

fn found(pages: Vec<SuspectPage>, all: u64) -> Vec<Finding> {
    let row = listed(pages, all);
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

fn read_at(row: SuspectPageRow, at: &str) -> SuspectPageSample {
    crate::suspect_pages::sample(row, UtcInstant::parse(at).unwrap()).unwrap()
}

/// What a person reads in the incident that began with the pages of `opened`.
fn told(row: &SuspectPageRow, opened: Option<&SuspectPageRow>) -> String {
    let told = incident::explain(row, opened);
    let [(_, said)] = told.claims.as_slice() else { panic!("{:?}", told.claims) };
    said.render()
}

/// Nobody has met this page for three months, and nobody has repaired it either. Whoever only hears of new ones never
/// learns that a restore from this database's backups brings the damage back.
#[test]
fn a_damaged_page_opens_an_incident_however_old_it_is_and_its_text_says_how_old() {
    let page = SuspectPage {
        minutes_ago: Some(92 * 24 * 60),
        ..damaged(118, PageDamage::BadChecksum, "2026-10-01T09:31:07.123")
    };
    let row = listed(vec![page], 1);
    assert!((DamagedData::KIND.shown_by)(&read_at(row.clone(), "2027-01-01T09:31:07Z")).is_some());
    let said = told(&row, None);
    assert!(said.contains("1:118 (wrong checksum, 2026-10-01 09:31, 92 days ago)."), "{said}");
    let met = |minutes| {
        let met = damaged(118, PageDamage::BadChecksum, "2026-10-01T09:31:07.123");
        told(&listed(vec![SuspectPage { minutes_ago: Some(minutes), ..met }], 1), None)
    };
    assert!(met(0).contains("09:31, 1 min ago)."), "the server counts whole minutes: {}", met(0));
    assert!(met(125).contains("09:31, 2 h 5 min ago)."), "{}", met(125));
    let german = culprit_model::i18n::LanguageContext::new("de").run(|| met(92 * 24 * 60));
    assert!(german.contains("09:31, 92 Tage her)."), "{german}");
}

/// With one failing disk a new page can come every hour. Whoever works on the incident has to see it at once, and nobody
/// wants an incident for each.
#[test]
fn a_new_page_joins_the_incident_of_its_database_and_is_named_first() {
    let known = || damaged(118, PageDamage::BadChecksum, "2026-10-10T09:31:07.123");
    let new = damaged(4_711, PageDamage::ReadFailed, "2026-10-10T10:02:00");
    let opened = listed(vec![known()], 1);
    // Somebody has met the known one again since, so the server lists it first.
    let again = damaged(118, PageDamage::BadChecksum, "2026-10-10T10:04:59");
    let later = listed(vec![again, new], 2);
    let (first, second) =
        (read_at(opened.clone(), "2026-10-10T09:32:00Z"), read_at(later.clone(), "2026-10-10T10:05:00Z"));
    assert_eq!((DamagedData::kept(&first), &first.key), (DamagedData::kept(&second), &second.key));
    let said = told(&later, Some(&opened));
    assert!(said.starts_with("New since this incident began: 1:4711. "), "{said}");
    assert!(said.contains("1:4711 (couldn't be read, 2026-10-10 10:02) and 1:118 (wrong checksum"), "{said}");
}

/// The server moves the time of a page each time that a query runs into it.
#[test]
fn the_same_page_met_again_is_not_called_new() {
    let at = |at| listed(vec![damaged(118, PageDamage::BadChecksum, at)], 1);
    let (opened, again) = (at("2026-10-10T09:31:07.123"), at("2026-10-10T10:04:59"));
    assert!(!told(&again, Some(&opened)).contains("New since"));
    // The first list named only ten of twelve, so the page can have been one of the two others.
    let cut = listed((1..=10).map(|page| damaged(page, PageDamage::TornPage, "2026-10-10T09:31:07")).collect(), 12);
    assert!(!told(&again, Some(&cut)).contains("New since"));
}

#[test]
fn the_incident_goes_on_until_the_last_page_is_repaired() {
    let [restored, still] = [118, 4_711].map(|page| damaged(page, PageDamage::BadChecksum, "2026-10-10T09:31:07.123"));
    let opened = listed(vec![restored, still.clone()], 2);
    let one_left = read_at(listed(vec![still], 1), "2026-10-10T11:00:00Z");
    assert!(!DamagedData::is_over(&one_left) && (DamagedData::KIND.shown_by)(&one_left).is_some());
    let said = told(&one_left.row, Some(&opened));
    assert!(said.contains("1:4711") && !said.contains("1:118") && !said.contains("New since"), "{said}");
    let none_left = read_at(listed(vec![], 0), "2026-10-10T12:00:00Z");
    assert!(DamagedData::is_over(&none_left) && (DamagedData::KIND.shown_by)(&none_left).is_none());
}

/// A rename moves the date of a database, and its damaged pages stay damaged. So they count, and the text says what else
/// can be the case.
#[test]
fn pages_from_before_a_rename_open_the_incident_and_say_whose_they_can_be() {
    let mut row = listed(vec![damaged(118, PageDamage::BadChecksum, "2026-10-01T09:31:07.123")], 1);
    let sentence = "One of them was last met before 2026-10-05 08:00, when this database was created or renamed. If another \
                    database had its number before, it can be from that one.";
    assert!(!told(&row, None).contains("created or renamed"), "nothing is older than this database");
    row.before_database = Some(PagesBeforeDatabase {
        pages: Counter::new(1),
        database_since_without_offset: "2026-10-05T08:00:00.120".into(),
    });
    assert!((DamagedData::KIND.shown_by)(&read_at(row.clone(), "2026-10-06T00:00:00Z")).is_some());
    let said = told(&row, None);
    assert!(said.contains(sentence), "{said}");
}

/// Whoever is woken by the incident needs the file, the page and the time, and what to do, as in the finding.
#[test]
fn an_incident_says_the_same_about_the_pages_as_the_finding() {
    let pages = vec![damaged(118, PageDamage::BadChecksum, "2026-10-10T09:31:07.123")];
    let finding = found(pages.clone(), 1).remove(0);
    let explained = incident::explain(&listed(pages, 1), None);
    let said: Vec<_> = explained.claims.iter().map(|(_, claim)| claim.render()).collect();
    assert_eq!(said, [finding.summary.as_str()]);
    assert_eq!(explained.action.unwrap().render(), finding.fix.unwrap().summary.as_str());
    assert_eq!(explained.verify.unwrap().render(), finding.verify[0].as_str());
}

/// Whoever has a damaged page asks which backup is from before the damage, and whether there can be more such pages.
#[test]
fn a_damaged_page_comes_with_the_last_good_check_and_how_pages_are_verified() {
    let told = |verify: Option<(u8, &str)>, checked: Option<&str>| {
        let mut row = listed(vec![damaged(118, PageDamage::BadChecksum, "2026-10-10T09:31:07.123")], 1);
        row.page_verify =
            verify.map(|(code, name)| DatabasePropertyCode { code: Some(code), description: Some(name.into()) });
        row.last_good_checkdb_without_offset = checked.map(Into::into);
        assert!(row.is_valid());
        let summary = DamagedDatabase::of(&row).summary();
        let effect = t!("check.damaged_pages.summary.effect");
        summary.split_once(&effect).unwrap().1.trim().to_owned()
    };
    assert_eq!(
        told(Some((2, "CHECKSUM")), Some("2026-10-03T02:15:09.870")),
        "The last DBCC CHECKDB without an error on record was at 2026-10-03 02:15. Page verify is CHECKSUM. SQL Server checks a \
         page only when it reads it."
    );
    assert_eq!(
        told(Some((1, "TORN_PAGE_DETECTION")), Some("1900-01-01T00:00:00")),
        "The server has no DBCC CHECKDB without an error on record for this database. Page verify is TORN_PAGE_DETECTION, so other \
         damaged pages can go unnoticed. CHECKSUM finds more kinds of damage."
    );
    assert_eq!(told(None, None), "", "a server that doesn't say it leaves both sentences out");
}
