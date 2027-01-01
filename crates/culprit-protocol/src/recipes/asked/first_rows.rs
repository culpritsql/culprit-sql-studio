//! Which rows of a list come first. A list that ends at its limit must not lose the very row that opens a case.
use super::{Opener, Questions};
use culprit_model::Result;

/// How a read makes sure that it brings the rows in trouble.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum First {
    /// The order of a statement begins with this: how bad a row is, or when it happened.
    Sorted(&'static str),
    /// A statement with this condition asks only for the rows in trouble. For a read that may not make the server sort.
    Picked(&'static str),
    /// No row in trouble can be missing without a limit being told. Says why.
    All(&'static str),
    /// The list still ends anywhere. Says what is missing. It counts as a mistake.
    Anywhere(&'static str),
}

/// A statement without what stands in parentheses and in quotes. Every character keeps its place.
fn outer(sql: &str) -> String {
    let (mut depth, mut quoted) = (0_usize, false);
    let mut hide = |byte: u8| {
        let is_outer = depth == 0 && !quoted;
        match byte {
            b'\'' => quoted = !quoted,
            b'(' if !quoted => depth += 1,
            b')' if !quoted => depth = depth.saturating_sub(1),
            _ => return if is_outer { byte.to_ascii_uppercase() as char } else { ' ' },
        }
        byte as char
    };
    sql.bytes().map(|byte| if byte.is_ascii() { hide(byte) } else { ' ' }).collect()
}

/// Whether the statement ends at a limit of rows and leaves it to the server which ones it brings. One or two rows are
/// the answer to a question about one thing.
fn is_unsorted(sql: &str) -> bool {
    let outer = outer(sql);
    let is_few = |rest: &str| {
        let number: String = rest.trim_start_matches(['(', ' ']).chars().take_while(char::is_ascii_digit).collect();
        number.parse::<u32>().is_ok_and(|rows| rows <= 2)
    };
    let limit = ["SELECT TOP", " LIMIT "].iter().find_map(|word| outer.rfind(word).map(|at| at + word.len()));
    // Nobody can give `SHOW` an order.
    let is_shown = outer.split_whitespace().find(|word| !["/*", "CULPRIT", "*/"].contains(word)) == Some("SHOW");
    limit.is_some_and(|at| !is_few(&sql[at..])) && !outer.contains("ORDER BY") && !is_shown
}

/// The statement in one line, with one space between two words.
fn in_one_line(sql: &str) -> String {
    sql.split_whitespace().collect::<Vec<_>>().join(" ")
}

impl Questions {
    /// What the reads that open a case don't do as they say.
    pub fn lists_that_lose_trouble(&self) -> Result<Vec<String>> {
        let mut mistakes = Vec::new();
        let reads = (self.sent)()?;
        for (opener, kind) in self.openers() {
            let Opener::Read(read, first) = opener else { continue };
            let own = reads.iter().filter(|sent| sent.id == read);
            let sent: Vec<_> = own.flat_map(|sent| &sent.statements).map(|sql| in_one_line(sql)).collect();
            let does_so = match first {
                First::Sorted(order) => {
                    let order = format!("ORDER BY {}", in_one_line(order));
                    sent.iter().any(|sql| sql.contains(&order))
                }
                First::Picked(condition) => {
                    let condition = in_one_line(condition);
                    !condition.is_empty() && sent.iter().any(|sql| sql.contains(&condition))
                }
                First::All(reason) => !reason.is_empty(),
                First::Anywhere(_) => false,
            };
            if !does_so {
                mistakes.push(format!("{read}: no statement does what is said about {kind}: {first:?}"));
            }
            if matches!(first, First::Sorted(_)) {
                let unsorted = sent.iter().filter(|sql| is_unsorted(sql));
                mistakes.extend(unsorted.map(|sql| format!("{read}: it ends at a limit without an order: {sql}")));
            }
        }
        mistakes.sort_unstable();
        mistakes.dedup();
        Ok(mistakes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recipes::asked::{Asks, CaseReads, SentByRead};

    const fn by(opened_by: &'static [Opener]) -> CaseReads {
        CaseReads { opened_by, asks: Asks::OwnReport }
    }

    /// A ship whose reads for leaks and for doors send these.
    macro_rules! mistakes {
        ($leaks:expr, $doors:expr) => {{
            const SHIP: Questions = Questions {
                own: &[&[
                    ("Flood", by(&[Opener::Read("ship.leaks", First::Sorted("litres DESC"))])),
                    ("Night", by(&[Opener::Read("ship.doors", First::Picked("WHERE is_open"))])),
                    ("Rust", by(&[Opener::Read("ship.pumps", First::All("It has three pumps."))])),
                    ("Smoke", by(&[Opener::LogFile])),
                ]],
                sent: || {
                    let sent = |id, statements: &[&str]| SentByRead {
                        id,
                        statements: statements.iter().map(ToString::to_string).collect(),
                    };
                    Ok(vec![
                        sent("ship.leaks", &["SELECT name FROM ship LIMIT 1", $leaks]),
                        sent("ship.doors", &[$doors]),
                        sent("ship.pumps", &["SELECT * FROM pumps LIMIT 4"]),
                    ])
                },
                ..Questions::NONE
            };
            SHIP.lists_that_lose_trouble().unwrap()
        }};
    }

    const LEAKS: &str = "SELECT * FROM leaks ORDER BY litres DESC";
    const DOORS: &str = "SELECT TOP (@P1) * FROM doors WHERE  is_open";

    #[test]
    fn a_list_has_the_order_or_the_condition_that_its_owner_names() {
        assert_eq!(mistakes!(LEAKS, DOORS), [""; 0]);
        assert_eq!(mistakes!("SELECT * FROM leaks\n ORDER BY litres\n DESC, deck LIMIT 5", DOORS), [""; 0]);
        const JOINED: &str =
            "SELECT d.* FROM (SELECT TOP (@P1) * FROM leaks ORDER BY litres DESC, deck) d JOIN decks USING (deck)";
        assert_eq!(mistakes!(JOINED, DOORS), [""; 0]);
        let by_name = mistakes!("SELECT * FROM leaks ORDER BY name, litres DESC LIMIT 5", DOORS);
        assert_eq!(by_name, ["ship.leaks: no statement does what is said about Flood: Sorted(\"litres DESC\")"]);
        let all_doors = mistakes!(LEAKS, "SELECT TOP (@P1) * FROM doors");
        assert_eq!(all_doors, ["ship.doors: no statement does what is said about Night: Picked(\"WHERE is_open\")"]);
        let without = mistakes!("SELECT * FROM leaks LIMIT 5", DOORS);
        assert_eq!(without.len(), 2, "no order, and not the one that was named: {without:?}");
        let by_the_other = mistakes!(DOORS, LEAKS);
        assert_eq!(by_the_other.len(), 3, "what another read sends doesn't count: {by_the_other:?}");
        // Only a constant may hold what `by` makes.
        const ANYWHERE: Questions = Questions {
            own: &[&[("Iceberg", by(&[Opener::Read("ship.radar", First::Anywhere("Icebergs come by name."))]))]],
            ..Questions::NONE
        };
        assert_eq!(ANYWHERE.lists_that_lose_trouble().unwrap().len(), 1);
    }

    #[test]
    fn a_list_that_ends_early_needs_an_order_of_its_own() {
        for unsorted in [
            "SELECT * FROM leaks LIMIT 5",
            "SELECT * FROM leaks LIMIT ?",
            "SELECT TOP (@P1) * FROM leaks",
            "SELECT TOP (200) * FROM (SELECT * FROM leaks ORDER BY litres DESC) l",
            "SELECT * FROM leaks WHERE name<>' ORDER BY ' LIMIT 5",
            "WITH l AS (SELECT * FROM leaks ORDER BY litres DESC) SELECT * FROM l LIMIT {rows:UInt32}",
        ] {
            assert!(is_unsorted(unsorted), "{unsorted}");
        }
        for sorted in [
            "SELECT * FROM leaks",
            "SELECT * FROM leaks ORDER BY name LIMIT 5",
            "SELECT TOP (@P1) * FROM leaks ORDER BY name",
            "SELECT TOP (1) * FROM leaks",
            "/* culprit */ SHOW WARNINGS LIMIT 2000",
            "SELECT * FROM leaks WHERE deck=(SELECT id FROM decks LIMIT 5) AND name<>'é' LIMIT 2",
        ] {
            assert!(!is_unsorted(sorted), "{sorted}");
        }
    }
}
