//! The early warnings of a window that somebody reads later.
use culprit_model::{Result, cause::CauseId, parse_utc_instant};
use std::collections::BTreeMap;

/// A finding of one of several analyses.
#[derive(Clone, Copy, Debug)]
pub struct Found<'a> {
    pub cause: &'a CauseId,
    /// The end of what the analysis looked at.
    pub until: &'a str,
    pub is_warning: bool,
}

/// Which of the findings to list: each early warning once, where it was found last.
pub fn listed(found: &[Found<'_>]) -> Result<Vec<bool>> {
    let mut newest = BTreeMap::new();
    for (index, row) in found.iter().enumerate().filter(|(_, row)| row.is_warning) {
        let at = parse_utc_instant(row.until)?;
        let kept = newest.entry(row.cause.as_str()).or_insert((at, index));
        if at > kept.0 {
            *kept = (at, index);
        }
    }
    let mut listed = vec![false; found.len()];
    newest.into_values().for_each(|(_, index)| listed[index] = true);
    Ok(listed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::cause::{CauseSubject, SubjectId};

    #[test]
    fn a_warning_is_listed_once_where_it_was_found_last() {
        let subject = SubjectId::of("a database", &CauseSubject::Database).unwrap();
        let [file, sequence] = ["file", "sequence"].map(|trouble| CauseId::of(&subject, trouble).unwrap());
        let row = |cause, hour, is_warning| (cause, format!("2020-01-01T{hour}:00:00Z"), is_warning);
        let rows = [
            row(&file, "07", true),
            row(&sequence, "09", true),
            row(&file, "09", true),
            row(&file, "08", true),
            row(&sequence, "10", false),
        ];
        let found: Vec<_> =
            rows.iter().map(|(cause, until, is_warning)| Found { cause, until, is_warning: *is_warning }).collect();
        assert_eq!(listed(&found).unwrap(), [false, true, true, false, false]);
        assert!(listed(&[Found { cause: &file, until: "yesterday", is_warning: true }]).is_err());
    }
}
