//! What the schema view says under each index: the same verdicts as the index checks, with the reason.
use super::*;
use crate::indexes::catalog::{KeyLayout, SearchIndex, Usage};
use culprit_check_kit::test_support::{ScanFixture, profile::PROFILE};
use culprit_model::{
    catalog::{IndexStat, IndexUsageScope},
    finding::Finding,
};

const SINCE: &str = "since 1 October";
const MONTH: Usage =
    Usage { scope: Some(IndexUsageScope::AllReadMembers), watched_days: Some(30.0), every_index_matters: false };

/// An index of 1 MB that nobody read.
fn unread(name: &str, columns: &[&str]) -> IndexStat {
    let fixture = ScanFixture::healthy()
        .index("orders", name, columns, |index| (index.reads, index.size_bytes) = (Some(0.0), Some(1_048_576.0)))
        .admit();
    fixture.base().fields().indexes[0].clone()
}

fn key() -> ForeignKey {
    let fixture = ScanFixture::healthy().foreign_key("orders", "customer_id", "customers", |_| {}).admit();
    fixture.base().fields().foreign_keys[0].clone()
}

fn notes(rows: &[IndexStat], keys: &[ForeignKey], usage: Usage) -> Vec<String> {
    let search = rows.iter().map(|row| SearchIndex::from_catalog(row, KeyLayout::Ordered)).collect();
    let review = CatalogReview::new(search, keys, usage, ScanFixture::TAKEN_AT, &PROFILE);
    let notes = index_notes(&review, SINCE, &[] as &[Finding]);
    notes.into_iter().map(|note| note.text).collect()
}

/// The one note under an index changed this way.
fn note(change: impl FnOnce(&mut IndexStat)) -> Option<String> {
    let mut row = unread("ix_customer", &["customer_id"]);
    change(&mut row);
    let mut notes = notes(&[row], &[], MONTH);
    assert!(notes.len() <= 1);
    notes.pop()
}

fn says(note: Option<String>, text: &str) {
    let said = note.expect("a note");
    assert!(said.contains(text), "{said}");
}

#[test]
fn an_unread_index_says_why_it_may_go_or_stay() {
    says(note(|_| {}), "every write to orders maintains it");
    says(note(|index| index.is_unique = true), "enforces uniqueness");
    says(note(|index| index.is_clustered = true), "holds the table's rows");
    says(note(|index| index.size_bytes = Some(1_024.0)), "costs too little");
    says(note(|index| index.size_bytes = None), "size isn't known");
    says(note(|index| index.created_at_latest = Some("2026-10-10T12:00:00Z".into())), "it may be new (it existed");
    says(note(|index| index.is_disabled = true), "Disabled");
    let unseen = |index: &mut IndexStat| (index.is_disabled, index.state) = (true, Some(IndexState::MaybeBuilding));
    says(note(unseen), "its build may still be running");
    says(note(|index| (index.state, index.reads) = (Some(IndexState::Building), None)), "Being built");
    let incomplete = |index: &mut IndexStat| (index.is_disabled, index.state) = (true, Some(IndexState::Incomplete));
    says(note(incomplete), "Marked invalid until every partition of the table has a valid part of it");
    assert_eq!(note(|index| index.reads = Some(1.0)), None);
    assert_eq!(note(|index| index.reads = None), None);
    assert_eq!(note(|index| index.is_primary_key = true), None);
    assert_eq!(note(|index| index.partition_of = Some("app.orders".into())), None);
}

#[test]
fn no_reads_say_little_until_every_reader_was_counted_for_a_week() {
    let rows = [unread("ix_customer", &["customer_id"])];
    let watched = |usage| notes(&rows, &[], usage).pop();
    says(watched(Usage { watched_days: Some(6.9), ..MONTH }), "a week of counting is needed");
    says(watched(Usage { watched_days: None, ..MONTH }), "a period the counters don't establish");
    says(watched(Usage { scope: None, ..MONTH }), "usage coverage of every member");
}

/// The date of all counters isn't the age of an index.
#[test]
fn an_index_may_be_new_only_when_its_date_isnt_that_of_all_counters() {
    const THREE_DAYS_AGO: &str = "2026-10-08T12:00:00Z";
    let dated = |counters_since: Option<&str>, watched_days| {
        let mut row = unread("ix_customer", &["customer_id"]);
        row.created_at_latest = Some(THREE_DAYS_AGO.into());
        row.counters_since = counters_since.map(Into::into);
        notes(&[row], &[], Usage { watched_days: Some(watched_days), ..MONTH }).pop()
    };
    says(dated(Some(THREE_DAYS_AGO), 3.0), "a week of counting is needed");
    says(dated(Some(THREE_DAYS_AGO), 30.0), "it may be new");
    says(dated(None, 3.0), "it may be new");
}

/// Another server may read the index, so the note says where nobody did.
#[test]
fn reads_counted_on_some_servers_are_said_to_be_those() {
    let counted = |scope, rows: &[IndexStat]| notes(rows, &[], Usage { scope: Some(scope), ..MONTH });
    let row = unread("ix_customer", &["customer_id"]);
    let here = counted(IndexUsageScope::ConnectedMember, std::slice::from_ref(&row));
    assert_eq!(here, ["Never read on this server since 1 October, yet every write to orders maintains it"]);
    let there = counted(IndexUsageScope::ObservedMembers, std::slice::from_ref(&row));
    says(there.into_iter().next(), "Never read on the cluster's current nodes since 1 October");

    let mut narrow = row;
    narrow.reads = Some(1.0);
    let replaced = counted(IndexUsageScope::ConnectedMember, &[narrow, unread("wide", &["customer_id", "day"])]);
    assert_eq!(replaced, ["Covered by wide: it leads with the same keys"], "nothing says that wide may go as well");
}

#[test]
fn a_foreign_key_behind_an_unread_index_is_named() {
    let backed = |change: fn(&mut IndexStat)| {
        let mut row = unread("ix_customer", &["customer_id"]);
        change(&mut row);
        notes(&[row], &[key()], MONTH).pop()
    };
    says(backed(|_| {}), "it also backs foreign key fk_orders_customer_id");
    says(backed(|index| index.size_bytes = None), "without it, deleting or updating a customers row");
}

#[test]
fn a_covered_index_says_by_which() {
    let mut wider = unread("a_wide", &["customer_id", "day"]);
    wider.reads = Some(5.0);
    let covered = notes(&[unread("ix_customer", &["customer_id"]), wider], &[], MONTH);
    assert_eq!(covered.len(), 1, "{covered:?}");
    says(covered.into_iter().next(), "Covered by a_wide");
    let mut same = unread("a_same", &["customer_id"]);
    same.reads = Some(5.0);
    says(notes(&[unread("ix_customer", &["customer_id"]), same], &[], MONTH).pop(), "Same keys as a_same");
}

#[test]
fn a_foreign_key_is_unindexed_only_where_the_whole_catalog_was_read() {
    let indexed = |indexed: bool, complete: bool| foreign_key_indexes(&[key()], |_| indexed, |_| complete)[0].indexed;
    assert_eq!(indexed(true, false), Some(true));
    assert_eq!(indexed(false, true), Some(false));
    assert_eq!(indexed(false, false), None);
    assert_eq!(index_counting(false, || "since".into()), "");
    assert_eq!(index_counting(true, || "since".into()), "since");
}
