//! Choose catalog heads only from already qualified originals.
use chrono::{DateTime, FixedOffset};

pub struct CatalogCandidate<'a, Original: ?Sized, Dataset> {
    pub dataset: Dataset,
    pub original: &'a Original,
    pub input: u16,
    pub until: DateTime<FixedOffset>,
}

pub struct CatalogHeads<'a, Original: ?Sized, Dataset> {
    entries: Vec<(CatalogCandidate<'a, Original, Dataset>, bool)>,
}

impl<Original: ?Sized, Dataset> Default for CatalogHeads<'_, Original, Dataset> {
    fn default() -> Self {
        Self { entries: Vec::new() }
    }
}

impl<'a, Original: ?Sized, Dataset: Eq> CatalogHeads<'a, Original, Dataset> {
    pub fn offer(&mut self, candidate: CatalogCandidate<'a, Original, Dataset>) {
        use std::cmp::Ordering;

        if let Some((head, ambiguous)) = self.entries.iter_mut().find(|(head, _)| head.dataset == candidate.dataset) {
            match candidate.until.cmp(&head.until) {
                Ordering::Less => {}
                Ordering::Equal => *ambiguous = true,
                Ordering::Greater => {
                    *head = candidate;
                    *ambiguous = false;
                }
            }
        } else {
            self.entries.push((candidate, false));
        }
    }

    pub fn finish(self) -> impl Iterator<Item = (CatalogCandidate<'a, Original, Dataset>, bool)> {
        self.entries.into_iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_newer_head_clears_an_ambiguous_clock() {
        let clock = |second| DateTime::parse_from_rfc3339(&format!("2026-01-01T00:00:0{second}Z")).unwrap();
        let candidate =
            |input, second| CatalogCandidate { dataset: "tables", original: &(), input, until: clock(second) };
        let mut heads = CatalogHeads::default();
        for row in [candidate(0, 3), candidate(1, 3), candidate(2, 2)] {
            heads.offer(row);
        }
        let (head, ambiguous) = heads.finish().next().unwrap();
        assert_eq!(head.input, 0);
        assert!(ambiguous);

        let mut heads = CatalogHeads::default();
        for row in [candidate(0, 3), candidate(1, 3), candidate(2, 4)] {
            heads.offer(row);
        }
        let (head, ambiguous) = heads.finish().next().unwrap();
        assert_eq!(head.input, 2);
        assert!(!ambiguous);
    }
}
