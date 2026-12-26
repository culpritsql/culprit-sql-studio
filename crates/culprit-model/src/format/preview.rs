//! Shortened text, and text that a terminal may show. JSON does its own escaping, so an agent's answer is only cut.

use std::borrow::Cow;

#[derive(Debug, PartialEq, Eq)]
pub struct TextPreview {
    pub text: String,
    pub truncated: bool,
}

/// The first `limit` characters as they are, followed by an ellipsis when any were left out.
pub fn excerpt(text: &str, limit: usize) -> TextPreview {
    bounded_characters(text.chars(), limit)
}

/// The text of an [`excerpt`].
pub fn text_excerpt(text: &str, limit: usize) -> String {
    excerpt(text, limit).text
}

/// One line for a terminal, cut to `limit` characters. A control character is written out, a line break as `\n`.
/// Everything else stays, also quotes and backslashes: they belong to names and sentences.
pub fn escaped_preview(text: &str, limit: usize) -> TextPreview {
    bounded_characters(text.chars().flat_map(visible), limit)
}

/// Text for a terminal that keeps its line breaks and tabs, such as SQL. Every other control character is written out.
pub fn terminal_text(text: &str) -> Cow<'_, str> {
    if !text.contains(|character| steers_a_terminal(character) && !matches!(character, '\n' | '\t')) {
        return Cow::Borrowed(text);
    }
    let mut shown = String::with_capacity(text.len());
    let mut rest = text.chars().peekable();
    while let Some(character) = rest.next() {
        match character {
            '\r' if rest.peek() == Some(&'\n') => {}
            '\n' | '\t' => shown.push(character),
            _ => shown.extend(visible(character)),
        }
    }
    Cow::Owned(shown)
}

/// Several lines for a terminal, cut to `limit` characters: SQL, or advice in paragraphs.
pub fn terminal_excerpt(text: &str, limit: usize) -> TextPreview {
    excerpt(&terminal_text(text), limit)
}

/// A control character, or one that turns the reading direction around and so changes the order of what is shown.
fn steers_a_terminal(character: char) -> bool {
    character.is_control() || matches!(character, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

fn visible(character: char) -> impl Iterator<Item = char> {
    let steers = steers_a_terminal(character);
    let written_out = steers.then(|| character.escape_debug()).into_iter().flatten();
    written_out.chain((!steers).then_some(character))
}

fn bounded_characters(mut characters: impl Iterator<Item = char>, limit: usize) -> TextPreview {
    let mut text = characters.by_ref().take(limit).collect::<String>();
    let truncated = characters.next().is_some();
    if truncated {
        text.push('…');
    }
    TextPreview { text, truncated }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn controls_are_visible_and_the_escaped_length_owns_truncation() {
        assert_eq!(escaped_preview("a\nb", 4), TextPreview { text: "a\\nb".into(), truncated: false });
        assert_eq!(escaped_preview("\n\n", 3), TextPreview { text: "\\n\\…".into(), truncated: true });
        let escape = escaped_preview("\u{1b}[31m", 32);
        assert_eq!(escape.text, "\\u{1b}[31m");
        assert!(!escape.truncated);
        assert_eq!(escaped_preview("a\u{202e}b\u{9b}", 32).text, "a\\u{202e}b\\u{9b}");
    }

    #[test]
    fn a_name_keeps_its_quotes_backslashes_and_accents() {
        let name = "HOST\\SQL01 can't \"see\" e\u{301} हिन्दी";
        assert_eq!(escaped_preview(name, 64).text, name);
        assert!(matches!(terminal_text(name), Cow::Borrowed(shown) if shown == name));
    }

    #[test]
    fn terminal_text_keeps_the_lines_of_sql_and_nothing_that_steers_the_terminal() {
        assert_eq!(
            terminal_text("CREATE INDEX \"ix\"\r\nON t (a)\n\t-- it's \\ \u{1b}[2J\rgone\u{202e}"),
            "CREATE INDEX \"ix\"\nON t (a)\n\t-- it's \\ \\u{1b}[2J\\rgone\\u{202e}"
        );
    }

    #[test]
    fn an_excerpt_for_a_terminal_keeps_paragraphs_and_counts_what_is_shown() {
        let advice = "End it.\n\nThen \u{1b}look.";
        assert_eq!(terminal_excerpt(advice, 64).text, "End it.\n\nThen \\u{1b}look.");
        assert_eq!(terminal_excerpt(advice, 9), TextPreview { text: "End it.\n\n…".into(), truncated: true });
    }

    #[test]
    fn unicode_is_preserved_at_the_exact_character_boundary() {
        assert_eq!(escaped_preview("é🦀", 2), TextPreview { text: "é🦀".into(), truncated: false });
        assert_eq!(escaped_preview("é🦀x", 2), TextPreview { text: "é🦀…".into(), truncated: true });
    }

    #[test]
    fn excerpts_keep_original_control_and_unicode_characters() {
        assert_eq!(excerpt("é\nx", 2), TextPreview { text: "é\n…".into(), truncated: true });
        assert_eq!(text_excerpt("é\n", 2), "é\n");
    }

    #[test]
    fn zero_characters_distinguishes_empty_from_omitted_text() {
        assert_eq!(escaped_preview("", 0), TextPreview { text: String::new(), truncated: false });
        assert_eq!(escaped_preview("x", 0), TextPreview { text: "…".into(), truncated: true });
    }
}
