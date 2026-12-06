//! Core statement admission and inspection use the portable SQL tokenizer.

pub use culprit_model::sql::lexer::{
    LexError, block_comments_for_grammar, block_comments_in_prefix_for_grammar, clean_identifier, dollar_quote_end,
    dollar_quoted_end, dollar_tag, escape_string_end, identifier_parts, line_end, opaque_identifier_spans, quoted_end,
    skip_quoted_bytes, unquote_identifier,
};
pub(crate) use culprit_model::sql::lexer::{Token, readings_for_grammar};
#[cfg(test)]
pub(crate) use culprit_model::sql::lexer::{literal_fragments_for_grammar, literal_free_readings_for_grammar};
pub use culprit_model::sql::{balanced_parens, block_comment_end, split_top_level_and};

#[cfg(test)]
pub(crate) use culprit_model::sql::lexer::lex_for_grammar;
