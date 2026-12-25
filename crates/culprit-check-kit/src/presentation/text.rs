//! Shared bounds for brief human reports.

pub const BRIEF_FINDING_LIMIT: usize = 3;
pub const BRIEF_TITLE_CHARS: usize = 160;

pub fn append_brief_titles<'a>(text: &mut String, titles: impl Iterator<Item = &'a str>) {
    append_brief_items(text, titles.map(|title| title.chars().take(BRIEF_TITLE_CHARS).collect()));
}

pub fn append_brief_details<'a>(text: &mut String, details: impl Iterator<Item = &'a str>, max_chars: usize) {
    append_brief_items(text, details.map(|detail| brief_detail(detail, max_chars)));
}

pub fn brief_detail(detail: &str, max_chars: usize) -> String {
    let mut chars = detail.chars();
    let mut displayed: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        displayed.push('…');
    }
    displayed
}

pub fn append_brief_items(text: &mut String, items: impl Iterator<Item = String>) {
    for item in items.take(BRIEF_FINDING_LIMIT) {
        text.push_str("\n• ");
        text.push_str(&item);
    }
}

/// Collapse whitespace and bound a database-sourced display label in characters.
pub fn compact_label(text: &str, max_chars: usize) -> String {
    brief_detail(&text.split_whitespace().collect::<Vec<_>>().join(" "), max_chars)
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_brief_report_has_three_titles_of_160_characters_at_most() {
        let long = "x".repeat(161);
        let mut text = String::new();
        super::append_brief_titles(&mut text, [long.as_str(), "second", "third", "fourth"].into_iter());
        assert_eq!(text, format!("\n• {}\n• second\n• third", &long[..160]));
    }

    #[test]
    fn clipping_collapses_whitespace_and_marks_the_cut() {
        assert_eq!(super::compact_label("SELECT  a,\n  b\tFROM t", 100), "SELECT a, b FROM t");
        assert_eq!(super::compact_label("abcdef", 3), "abc…");
    }
}
