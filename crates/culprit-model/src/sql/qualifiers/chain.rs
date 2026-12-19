//! Read qualified names once, including missing components and wildcard suffixes.
//! The caller decides whether the first token is a relation, type, column or field.

use super::{Position, QualifierEdit, QualifierPolicy, Tok, TokKind, builtin_qualifier};

struct Wildcard {
    start: usize,
    follows_gap: bool,
}

pub(super) struct NameChain<'a> {
    parts: Vec<Tok<'a>>,
    after_last_gap: Option<usize>,
    wildcard: Option<Wildcard>,
}

impl Tok<'_> {
    fn needs_mask(self, dotted: bool) -> bool {
        self.kind == TokKind::InvalidQuotedIdent || (dotted && self.kind == TokKind::NumberPart)
    }
}

impl<'a> NameChain<'a> {
    /// Return the first token after the name. A dangling separator invalidates the whole edit.
    pub(super) fn read(tokens: &[Tok<'a>], start: usize) -> Option<(Self, usize)> {
        let first = *tokens.get(start).filter(|token| token.kind.is_name_part())?;
        let mut chain = Self { parts: vec![first], after_last_gap: None, wildcard: None };
        let mut end = start + 1;
        while tokens.get(end).is_some_and(|token| token.kind == TokKind::Dot) {
            let separator = end;
            while tokens.get(end).is_some_and(|token| token.kind == TokKind::Dot) {
                end += 1;
            }
            let follows_gap = end - separator > 1;
            let part = *tokens.get(end)?;
            end += 1;
            if part.kind == TokKind::Star {
                chain.wildcard = Some(Wildcard { start: part.start, follows_gap });
                break;
            }
            if !part.kind.is_name_part() {
                return None;
            }
            if follows_gap {
                chain.after_last_gap = Some(chain.parts.len());
            }
            chain.parts.push(part);
        }
        Some((chain, end))
    }

    pub(super) fn edit_fields(&self, policy: &QualifierPolicy<'_>, edits: &mut Vec<QualifierEdit>) -> Option<()> {
        if self.wildcard.is_some() || self.after_last_gap.is_some() {
            return None;
        }
        self.emit(policy.text, policy.keep_parts, edits);
        Some(())
    }

    pub(super) fn edit_name(
        &self,
        policy: &QualifierPolicy<'_>,
        relation: bool,
        following: &[Tok<'_>],
        edits: &mut Vec<QualifierEdit>,
    ) {
        let first = self.parts[0];
        let keep = if policy.keep_parts == 1
            && self.parts.len() == 2
            && self.after_last_gap.is_none()
            && builtin_qualifier(policy.grammar, &policy.text[first.start..first.end])
        {
            2
        } else if policy.position == Position::Statement && (self.after_last_gap.is_some() || self.wildcard.is_some()) {
            // A wildcard or skipped part does not prove a schema-qualified column.
            1
        } else if relation || self.wildcard.is_some() || follows_as_relation(following) {
            policy.keep_parts
        } else {
            policy.keep_parts.saturating_add(1)
        };
        self.emit(policy.text, keep, edits);
    }

    fn keep_from(&self, keep: usize, dotted: bool) -> usize {
        let leading_masks = self.parts.iter().take_while(|part| part.kind == TokKind::EllipsisPart).count();
        let base = self.after_last_gap.unwrap_or(leading_masks);
        let mut index = base.max(self.parts.len().saturating_sub(keep));
        // Consecutive masked names collapse to a single prefix.
        if index > 0 || self.parts[0].needs_mask(dotted) {
            while self
                .parts
                .get(index)
                .is_some_and(|part| part.kind == TokKind::EllipsisPart || part.needs_mask(dotted))
            {
                index += 1;
            }
        }
        index
    }

    fn emit(&self, text: &str, keep: usize, edits: &mut Vec<QualifierEdit>) {
        let first = self.parts[0];
        if let Some(Wildcard { start, follows_gap: true }) = self.wildcard {
            edits.push((first.start, start, "…."));
            return;
        }
        let dotted = self.parts.len() >= 2 || self.wildcard.is_some();
        let index = self.keep_from(keep, dotted);
        let retained = &self.parts[index..];
        if index > 0 {
            let prefix_end =
                retained.first().map(|part| part.start).or_else(|| self.wildcard.as_ref().map(|star| star.start));
            let single_mask = index == 1 && first.kind == TokKind::EllipsisPart;
            if let Some(end) = prefix_end {
                let canonical =
                    single_mask && self.after_last_gap.is_none() && text.get(first.start..end) == Some("….");
                if !canonical {
                    edits.push((first.start, end, "…."));
                }
            } else if !single_mask {
                edits.push((first.start, self.parts[index - 1].end, "…"));
            }
        }
        for part in retained.iter().filter(|part| part.needs_mask(dotted)) {
            edits.push((part.start, part.end, "…"));
        }
    }
}

/// A call or the base of a composite field access retains the same depth as a relation.
fn follows_as_relation(following: &[Tok<'_>]) -> bool {
    match following.first().map(|t| t.kind) {
        Some(TokKind::LParen) => true,
        Some(TokKind::RParen) => {
            following.iter().find(|t| t.kind != TokKind::RParen).is_some_and(|t| t.kind == TokKind::Dot)
        }
        _ => false,
    }
}
