//! Evaluate and word a fix against the optimizer's verified existing-index candidates.
use culprit_model::{Fix, format, t};

use crate::optimizer_index_check::CandidateFix;
use crate::optimizer_requests::Candidate;

mod selection;
pub use selection::{CatalogIndex, choose_candidate_fix, serving_index};

pub enum ExactMatch<I> {
    AlreadyServes(I),
    CanWiden(I),
    CannotWiden(I),
}

pub fn select_remedy<I>(
    exact: Option<ExactMatch<I>>,
    widen_overlap: impl FnOnce() -> Option<Remedy<I>>,
    create_note: impl FnOnce() -> Option<CreateNote<I>>,
) -> Remedy<I> {
    match exact {
        Some(ExactMatch::AlreadyServes(index)) => Remedy::Starts(index),
        Some(ExactMatch::CanWiden(index)) => Remedy::Widen(index),
        Some(ExactMatch::CannotWiden(index)) => Remedy::Create { refused: Some(index), note: create_note() },
        None => widen_overlap().unwrap_or_else(|| Remedy::Create { refused: None, note: create_note() }),
    }
}

pub struct FixWriter<'a, I, Widen, Create, ReadFilter> {
    pub index_name: fn(I) -> &'a str,
    pub index_filter: fn(I) -> Option<&'a str>,
    pub widen: Widen,
    pub create: Create,
    pub read_filter: ReadFilter,
}

pub fn word_remedy<'a, I: Copy>(
    c: &Candidate,
    linked_count: usize,
    remedy: &Remedy<I>,
    writer: FixWriter<
        'a,
        I,
        impl Fn(I, &[String]) -> Fix,
        impl Fn(&[String], &[String], String) -> Fix,
        impl Fn(&str) -> String,
    >,
) -> CandidateFix {
    let FixWriter { index_name, index_filter, widen, create, read_filter: readable_filter } = writer;
    let filtered = |index| match index_filter(index) {
        Some(filter) => ("yes", readable_filter(filter)),
        None => ("no", String::new()),
    };
    let keys = c.keys();
    match remedy {
        Remedy::Widen(existing) => {
            CandidateFix { fix: widen(*existing, &c.include), widens: Some(index_name(*existing).to_owned()) }
        }
        Remedy::WidenOverlap { index, seeks, missing, add } => {
            let (filtered, filter) = filtered(*index);
            let summary = if missing.is_empty() {
                t!(
                    "check.missing_index.fix.widen_covers",
                    index = index_name(*index),
                    seeks = format::list(seeks),
                    filtered = filtered,
                    filter = &filter,
                    add = format::list(add),
                    n = linked_count
                )
            } else {
                t!(
                    "check.missing_index.fix.widen_checks",
                    index = index_name(*index),
                    seeks = format::list(seeks),
                    filtered = filtered,
                    filter = &filter,
                    missing = format::list(missing),
                    add = format::list(add)
                )
            };
            CandidateFix {
                fix: Fix {
                    summary: [summary, t!("check.missing_index.fix.keeps_definition")].join(" "),
                    ..widen(*index, add)
                },
                widens: Some(index_name(*index).to_owned()),
            }
        }
        Remedy::Create { refused, note } => {
            let mut summary: Vec<String> = refused.iter().map(|i| widen(*i, &c.include).summary).collect();
            summary.push(t!(
                "check.missing_index.fix.create",
                keys = format::list(&keys),
                included = if c.include.is_empty() { "no" } else { "yes" },
                include = format::list(&c.include)
            ));
            // Key order is a choice only among two or more columns compared with a value.
            if c.equality.len() >= 2 {
                summary.push(t!("check.missing_index.fix.key_order"));
            }
            match note {
                Some(CreateNote::Bystander(i, has)) => summary.push(t!(
                    "check.missing_index.fix.bystander",
                    index = index_name(*i),
                    has = if matches!(has, Has::Keys) { "keys" } else { "leads" },
                    seeks = match has {
                        Has::Keys => String::new(),
                        Has::Leads(seeks) => format::list(seeks),
                    },
                    filter = readable_filter(index_filter(*i).unwrap_or_default()),
                    asking = match linked_count {
                        0 => "none",
                        1 => "one",
                        _ => "many",
                    }
                )),
                Some(CreateNote::LacksRange { index, seeks, missing }) => {
                    let (filtered, filter) = filtered(*index);
                    summary.push(t!(
                        "check.missing_index.fix.lacks_range",
                        index = index_name(*index),
                        seeks = format::list(seeks),
                        filtered = filtered,
                        filter = &filter,
                        missing = format::list(missing)
                    ));
                }
                None => {}
            }
            CandidateFix { fix: create(&keys, &c.include, summary.join(" ")), widens: None }
        }
        Remedy::Starts(existing) => CandidateFix {
            fix: Fix {
                summary: t!("check.missing_index.fix.starts", index = index_name(*existing)),
                sql: None,
                cost: None,
            },
            widens: Some(index_name(*existing).to_owned()),
        },
    }
}

/// What an optimizer request's fix is (its include list already trimmed), decided before a word of it is written.
pub enum Remedy<I> {
    /// Widen the index that has its keys, or bring a disabled one back: `widen_index`'s statement.
    Widen(I),
    /// Widen an index that already finds the rows by all of the request's columns but those it then checks
    /// (`missing`), including `add`.
    WidenOverlap { index: I, seeks: Vec<String>, missing: Vec<String>, add: Vec<String> },
    /// Create a new index. `refused`: the index with its keys, which can't be widened (`widen_index` says why).
    Create { refused: Option<I>, note: Option<CreateNote<I>> },
    /// An index already starts with its columns.
    Starts(I),
}

/// What a new index's fix says of an index already on the table.
pub enum CreateNote<I> {
    /// A filtered index that has (or leads with) the request's columns, which its queries don't fit.
    Bystander(I, Has),
    /// An index that finds the rows by the request's equality columns but has no key for its range.
    LacksRange { index: I, seeks: Vec<String>, missing: Vec<String> },
}

/// What a filtered index has of a request it can't serve.
pub enum Has {
    /// The request's keys.
    Keys,
    /// Its leading keys are these of the request's columns.
    Leads(Vec<String>),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_matching_index_blocks_unneeded_work_and_a_refused_widen_uses_only_the_create_path() {
        let on_overlap = || panic!("exact match must precede overlap");
        assert!(matches!(
            select_remedy(Some(ExactMatch::AlreadyServes("existing")), on_overlap, || panic!("unneeded create")),
            Remedy::Starts("existing"),
        ));
        assert!(matches!(
            select_remedy(Some(ExactMatch::CannotWiden("existing")), on_overlap, || Some(CreateNote::Bystander(
                "filtered",
                Has::Keys
            )),),
            Remedy::Create { refused: Some("existing"), note: Some(CreateNote::Bystander("filtered", Has::Keys)) },
        ));
    }
}
