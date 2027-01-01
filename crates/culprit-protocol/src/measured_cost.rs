//! What a read cost on a real server, as a file beside the reads of its engine keeps it, and whether that still says something
//! about the read. A measuring script writes the file, and a test of the engine's own package asks here.
//!
//! The file has one entry for each read: the fingerprint of the statements that were measured, and the worst run at each
//! size of the server. It holds only numbers. Why a read has none is for its engine to say.
use crate::declared_read_fingerprint;
use culprit_model::releases::{Release, nearest_measured};
use serde_json::Value;
use std::collections::BTreeSet;

/// One entry, without the numbers of its engine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry<'a> {
    pub statements: &'a str,
    /// Each size of the server, and whether every run there had an answer.
    pub answered: Vec<(&'a str, bool)>,
}

/// Names the statements that a read sends, for an engine that signs nothing else of a read together with them.
pub fn statements_fingerprint(statements: &[String]) -> String {
    declared_read_fingerprint(&[], &[], statements.iter().map(String::as_str))
}

/// Why the entry says nothing about the read as it is today.
pub fn fault(id: &str, statements: &str, entry: Option<&Entry<'_>>) -> Option<String> {
    let Some(entry) = entry else { return Some(format!("{id} has no entry")) };
    if entry.answered.is_empty() {
        return Some(format!("{id} has no numbers"));
    }
    if entry.statements != statements {
        return Some(format!("{id} sends other statements than those that were measured. Its own are {statements}"));
    }
    let without: Vec<_> = entry.answered.iter().filter(|(_, answered)| !answered).map(|(size, _)| *size).collect();
    // A read that stops early costs less than one that answers.
    (!without.is_empty())
        .then(|| format!("{id} gave no answer at {}, so its numbers are no cost", without.join(" and ")))
}

/// The entries of a file that a script wrote.
pub fn entries(file: &Value) -> Vec<(&str, Entry<'_>)> {
    let reads = file["reads"].as_object().expect("a file with the reads of an engine");
    reads
        .iter()
        .map(|(id, read)| {
            let sizes = read["sizes"].as_object().into_iter().flatten();
            let answered = sizes.map(|(size, cost)| (size.as_str(), cost["answered"] == true)).collect();
            (id.as_str(), Entry { statements: read["statements"].as_str().unwrap_or_default(), answered })
        })
        .collect()
}

/// The numbers that don't say where and when they were measured. Each one says it itself, because a later run measures only
/// some of them again.
pub fn without_an_origin(file: &Value) -> Vec<&str> {
    let reads = file["reads"].as_object().expect("a file with the reads of an engine");
    let says_it = |number: &Value| {
        number["server"].as_str().is_some_and(|server| !server.is_empty())
            && number["measured_on"].as_str().is_some_and(|day| day.len() == "2026-12-27".len())
            && number["emulated_cpu"].is_boolean()
    };
    let numbers = |read: &Value| {
        let sizes = read["sizes"].as_object().into_iter().flat_map(|sizes| sizes.values().cloned().collect::<Vec<_>>());
        sizes.chain(read["at_high_cpu"].as_array().into_iter().flatten().cloned()).collect::<Vec<_>>()
    };
    reads.iter().filter(|(_, read)| !numbers(read).iter().all(says_it)).map(|(id, _)| id.as_str()).collect()
}

/// A read, and what it sends to each known release that its approval covers: the release and the fingerprint.
pub struct Approved<'a> {
    pub id: &'a str,
    pub sends: Vec<(Release, String)>,
}

/// What a script measured on one release, and that release.
pub type Measured = (Release, Value);

/// The numbers of a release count for the statements that the read sends there. A release on which nobody has measured this
/// read gets the limits of the nearest one that has numbers of it, whose statements can be others.
fn faults(read: &Approved<'_>, measured: &[Measured]) -> Vec<String> {
    let entry = |file| entries(file).into_iter().find(|(id, _)| *id == read.id).map(|(_, entry)| entry);
    let measured: Vec<_> = measured.iter().filter_map(|(release, file)| Some((*release, entry(file)?))).collect();
    let releases: Vec<_> = measured.iter().map(|(release, _)| *release).collect();
    let of = |(release, statements): &(Release, String)| {
        let Some(nearest) = nearest_measured(&releases, release.numbers) else {
            return Some(format!("{} was measured on no release", read.id));
        };
        let entry = measured.iter().find_map(|(release, entry)| (release == nearest).then_some(entry))?;
        let statements = if nearest == release { statements } else { entry.statements };
        fault(read.id, statements, Some(entry)).map(|fault| format!("{fault}, on {}", nearest.name))
    };
    read.sends.iter().filter_map(of).collect()
}

/// Every approval that rests on no numbers of today's statements. `without_numbers` lists those that everybody knows about,
/// by the reason. An entry there that isn't needed is a mistake as well, so the list only gets shorter.
pub fn mistaken_approvals(
    approved: &[Approved<'_>],
    measured: &[Measured],
    without_numbers: &[(&str, &[&str])],
) -> Vec<String> {
    let mut needless: BTreeSet<_> = without_numbers.iter().flat_map(|(_, reads)| reads.iter().copied()).collect();
    let mut mistakes = Vec::new();
    for read in approved {
        let faults = faults(read, measured);
        if faults.is_empty() || !needless.remove(read.id) {
            mistakes.extend(faults);
        }
    }
    mistakes.extend(needless.iter().map(|id| format!("{id} has its numbers now, or needs none. Take it off the list")));
    mistakes
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const FIRST: Release = Release { name: "1", numbers: &[1] };
    const SECOND: Release = Release { name: "2", numbers: &[2] };

    #[test]
    fn an_approval_needs_numbers_for_each_of_its_releases_unless_the_list_says_why_not() {
        let file = |statements: &str| json!({"reads": {"a": {"statements": statements, "sizes": {"small": {"answered": true}}}}});
        let sends = |releases: &[Release]| releases.iter().map(|release| (*release, "now".to_owned())).collect();
        let approved = [Approved { id: "a", sends: sends(&[FIRST, SECOND]) }];
        let measured = |second: &str| [(FIRST, file("now")), (SECOND, file(second))];
        let of = |measured: &[Measured], listed: &[&str]| mistaken_approvals(&approved, measured, &[("why", listed)]);
        assert_eq!(of(&measured("now"), &[]), [""; 0]);
        let changed = of(&measured("before"), &[]);
        assert!(changed.len() == 1 && changed[0].contains("sends other statements") && changed[0].ends_with("on 2"));
        assert_eq!(of(&measured("now")[..1], &[]), [""; 0], "the second release gets the limits of the first");
        assert_eq!(of(&measured("before")[1..], &[]), changed, "its own numbers have to be about today's statements");
        assert_eq!(of(&[], &[]), ["a was measured on no release"; 2]);
        let without_it = (FIRST, json!({"reads": {"another read": {}}}));
        let later = [without_it.clone(), (SECOND, file("now"))];
        assert_eq!(of(&later, &[]), [""; 0], "the file of the first release has only another read");
        assert_eq!(of(&[without_it], &[]), ["a was measured on no release"; 2]);
        assert_eq!(of(&measured("before"), &["a"]), [""; 0]);
        assert_eq!(of(&measured("now"), &["a"]).len(), 1, "its numbers are there");
        assert_eq!(of(&measured("now"), &["b"]).len(), 1, "nobody approves it");
    }

    #[test]
    fn numbers_count_only_for_the_statements_that_were_measured_and_only_with_an_answer() {
        let good = Entry { statements: "now", answered: vec![("small", true), ("large", true)] };
        let of = |entry: &Entry<'_>| fault("a", "now", Some(entry));
        assert_eq!(of(&good), None);
        assert_eq!(fault("a", "now", None).unwrap(), "a has no entry");
        assert_eq!(of(&Entry { answered: vec![], ..good.clone() }).unwrap(), "a has no numbers");
        let before = Entry { statements: "before", ..good.clone() };
        assert!(of(&before).unwrap().starts_with("a sends other statements than those that were measured"));
        let stopped = Entry { answered: vec![("small", true), ("large", false)], ..good };
        assert_eq!(of(&stopped).unwrap(), "a gave no answer at large, so its numbers are no cost");
    }

    #[test]
    fn a_file_says_what_each_entry_has() {
        let number = json!({"answered": true, "server": "18.6", "measured_on": "2026-12-30", "emulated_cpu": false});
        let nowhere = json!({"answered": false, "server": "", "measured_on": "2026-12-30", "emulated_cpu": false});
        let file = json!({"reads": {
            "a": {"statements": "x", "sizes": {"small": number}},
            "b": {"statements": "y", "sizes": {"large": nowhere}},
            "d": {"sizes": {"small": number}, "at_high_cpu": [{"cpu_ms": 1}]},
        }});
        let found = entries(&file);
        assert_eq!(found[0], ("a", Entry { statements: "x", answered: vec![("small", true)] }));
        assert_eq!(found[1].1.answered, [("large", false)]);
        assert_eq!(without_an_origin(&file), ["b", "d"]);
    }

    #[test]
    fn a_boundary_between_two_statements_is_a_part_of_the_fingerprint() {
        let of = |statements: &[&str]| {
            statements_fingerprint(&statements.iter().map(|one| (*one).to_owned()).collect::<Vec<_>>())
        };
        assert_ne!(of(&["ab", "c"]), of(&["a", "bc"]));
        assert_ne!(of(&["a", "b"]), of(&["b", "a"]));
    }
}
