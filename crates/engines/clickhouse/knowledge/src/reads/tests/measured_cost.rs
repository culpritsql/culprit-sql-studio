//! Holds each approval against what `dev/clickhouse_read_cost.py` measured on a server of the same release.
use crate::reads::{Approval, Recipe, RecipeKind, recipes};
use culprit_model::releases::Release;
use culprit_protocol::measured_cost::{
    Approved, Measured, entries, fault, mistaken_approvals, statements_fingerprint, without_an_origin,
};

/// What was measured on each release. Every release gets the same statements.
const MEASURED: &[(Release, &str)] = &[(NEWEST, include_str!("../recipes/measured_cost/26.8.json"))];

/// A read has an approval for every release, also before anybody has measured it.
const NEWEST: Release = Release { name: "26.8", numbers: &[26, 8] };

/// No statement of a read that comes by itself, or for an incident, may take longer.
const SLOWEST_MS: u64 = 500;
/// The question about one run that has ended goes over the log until it finds it. It comes once for an incident.
const SLOWEST_RECORDED_MS: u64 = 5_000;

fn sends(read: &Recipe) -> String {
    statements_fingerprint(&read.templates().map(str::to_owned).collect::<Vec<_>>())
}

fn files() -> Vec<Measured> {
    MEASURED.iter().map(|(release, text)| (*release, serde_json::from_str(text).unwrap())).collect()
}

/// The sizes of a server on which a read has to be cheap enough. An incident asks about one run, so the smallest says what
/// that costs.
fn sizes(kind: RecipeKind) -> &'static [&'static str] {
    match kind {
        RecipeKind::Operational | RecipeKind::Activity | RecipeKind::NodeHealth => &["small", "medium", "large"],
        RecipeKind::RecordedExecution | RecipeKind::CurrentRequestWork => &["small"],
    }
}

/// Why the saved numbers don't show that the read is cheap enough.
fn lacks(read: &Recipe, files: &[Measured]) -> Vec<String> {
    let most = if read.kind == RecipeKind::RecordedExecution { SLOWEST_RECORDED_MS } else { SLOWEST_MS };
    let of_each = files.iter().flat_map(|(release, file)| {
        sizes(read.kind).iter().filter_map(move |size| {
            let fault = match file["reads"][read.id]["sizes"][size]["slowest_ms"].as_u64() {
                None => "has no numbers".to_owned(),
                Some(slowest) if slowest > most => format!("has a statement of {slowest} ms"),
                Some(_) => return None,
            };
            Some(format!("{} {fault} at {size} on {}", read.id, release.name))
        })
    });
    of_each.collect()
}

/// The collector's own approval covers all of them.
#[test]
fn every_approved_read_is_cheap_enough_or_says_why_nobody_knows_that() {
    let files = files();
    let (measured, counted): (Vec<_>, Vec<_>) =
        recipes().partition(|read| matches!(read.approval, Approval::Measured(_)));
    let approved: Vec<_> =
        measured.iter().map(|read| Approved { id: read.id, sends: vec![(NEWEST, sends(read))] }).collect();
    assert!(!approved.is_empty());
    assert_eq!(mistaken_approvals(&approved, &files, &[]), [""; 0], "measure with dev/clickhouse_read_cost.py");
    assert_eq!(measured.iter().flat_map(|read| lacks(read, &files)).collect::<Vec<_>>(), [""; 0]);
    for read in counted {
        assert!(!lacks(&read, &files).is_empty(), "{} has its numbers now, so it's Approval::Measured", read.id);
    }
}

#[test]
fn every_number_belongs_to_a_declared_read_and_says_where_it_was_measured() {
    for (release, file) in files() {
        assert_eq!(without_an_origin(&file), [""; 0], "{}", release.name);
        for (id, entry) in entries(&file) {
            let read = recipes().find(|read| read.id == id).unwrap_or_else(|| panic!("nobody declares {id}"));
            assert_eq!(fault(id, &sends(&read), Some(&entry)), None, "on {}", release.name);
        }
    }
}

#[test]
#[ignore = "asked by dev/clickhouse_read_cost.py"]
fn says_what_each_read_sends() {
    for read in recipes() {
        println!("STATEMENTS {} {}", read.id, sends(&read));
    }
}
