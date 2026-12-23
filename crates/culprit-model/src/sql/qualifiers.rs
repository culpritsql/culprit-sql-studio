//! Dotted names in the statement, expression and native plan redactors.
//! Tokens keep offsets into their own buffer. Never interpret a literal as an identifier.

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum TokKind<'a> {
    Word(&'a str),
    ChainPart,
    NumberPart,
    EllipsisPart,
    InvalidQuotedIdent,
    Dot,
    RParen,
    Star,
    Other,
    Unclassifiable,
}
#[derive(Clone, Copy)]
pub(crate) struct Tok<'a> {
    pub(crate) start: usize,
    pub(crate) end: usize,
    pub(crate) kind: TokKind<'a>,
}

/// The span of a name part that is masked.
pub(crate) type MaskedPart = (usize, usize);

impl TokKind<'_> {
    pub(crate) fn punctuation(text: &str) -> Self {
        match text {
            ")" => Self::RParen,
            "*" => Self::Star,
            _ => Self::Other,
        }
    }

    pub(crate) fn is_name_part(self) -> bool {
        matches!(
            self,
            Self::Word(_) | Self::ChainPart | Self::NumberPart | Self::EllipsisPart | Self::InvalidQuotedIdent
        )
    }
}

pub(crate) fn mask_parts(text: &str, masked: &[MaskedPart]) -> Option<String> {
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for &(start, end) in masked {
        if start < cursor || end > text.len() || start > end {
            return None;
        }
        out.push_str(&text[cursor..start]);
        out.push('…');
        cursor = end;
    }
    out.push_str(&text[cursor..]);
    Some(out)
}

/// The parts of dotted names that can't be a name, and so can hold a value: a quoted part with characters that no name
/// has, and a number. Return `None` when a dot doesn't join two names, because then the text isn't what it looks like.
pub(crate) fn parts_that_name_nothing(tokens: &[Tok<'_>]) -> Option<Vec<MaskedPart>> {
    let mut masked = Vec::new();
    let mut index = 0;
    while let Some(token) = tokens.get(index) {
        let previous = index.checked_sub(1).map(|i| tokens[i].kind);
        let touches_dot =
            previous == Some(TokKind::Dot) || tokens.get(index + 1).is_some_and(|t| t.kind == TokKind::Dot);
        let start = match token.kind {
            TokKind::Unclassifiable if touches_dot => return None,
            // A name starts with a dot only as a field of a composite value: (rec).field.
            TokKind::Dot if previous == Some(TokKind::RParen) => index + 1,
            TokKind::Dot => return None,
            kind if kind.is_name_part() => index,
            _ => {
                index += 1;
                continue;
            }
        };
        let end = name_end(tokens, start)?;
        let dotted = end - start > 1;
        let names_nothing = |kind| kind == TokKind::InvalidQuotedIdent || (dotted && kind == TokKind::NumberPart);
        masked.extend(
            tokens[start..end].iter().filter(|part| names_nothing(part.kind)).map(|part| (part.start, part.end)),
        );
        index = end;
    }
    Some(masked)
}

/// Where the name that starts at `start` ends. Parts can be missing between two dots, and `*` can only be the last one.
fn name_end(tokens: &[Tok<'_>], start: usize) -> Option<usize> {
    let mut end = start;
    loop {
        let part = tokens.get(end)?.kind;
        end += 1;
        if part == TokKind::Star && end - start > 1 {
            return Some(end);
        }
        if !part.is_name_part() {
            return None;
        }
        if tokens.get(end).is_none_or(|token| token.kind != TokKind::Dot) {
            return Some(end);
        }
        while tokens.get(end).is_some_and(|token| token.kind == TokKind::Dot) {
            end += 1;
        }
    }
}
