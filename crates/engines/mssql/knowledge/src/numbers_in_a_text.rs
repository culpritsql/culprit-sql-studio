//! A few rows of whole numbers in one text parameter, for a statement that has to answer while tempdb has no page to give.
//!
//! A table variable needs pages of tempdb, and SQL Server keeps xml and long texts there too. Here every number has a fixed
//! width, so the statement finds it by its place and the server keeps nothing.
use crate::row::invalid_data;
use crate::sql_parameter::SqlParameter;
use culprit_model::Result;

/// So many characters fit into a parameter that isn't a large object for SQL Server.
const LONGEST: usize = 4_000;

/// At most `rows` rows. Each column has a name and a width.
pub(crate) struct NumbersInAText<const COLUMNS: usize> {
    rows: usize,
    columns: [(&'static str, usize); COLUMNS],
}

impl<const COLUMNS: usize> NumbersInAText<COLUMNS> {
    pub const fn new(rows: usize, columns: [(&'static str, usize); COLUMNS]) -> Self {
        let numbers = Self { rows, columns };
        assert!(rows * numbers.width() <= LONGEST, "SQL Server keeps a longer text in tempdb");
        numbers
    }

    const fn width(&self) -> usize {
        let (mut width, mut at) = (0, 0);
        while at < COLUMNS {
            width += self.columns[at].1;
            at += 1;
        }
        width
    }

    /// The rows of this parameter as a relation. `ordinal` is the place of a row, counted from 0.
    pub fn relation(&self, parameter: &str) -> String {
        let places = (0..self.rows).map(|place| format!("({place})")).collect::<Vec<_>>().join(",");
        let row = self.width();
        let mut from = 1;
        let columns = self.columns.map(|(name, width)| {
            let column = format!(",CONVERT(int,SUBSTRING({parameter},place.ordinal*{row}+{from},{width})) AS {name}");
            from += width;
            column
        });
        format!(
            "(SELECT place.ordinal{} FROM(VALUES{places}) place(ordinal) WHERE place.ordinal*{row}<LEN({parameter}))",
            columns.concat()
        )
    }

    pub fn parameter(&self, rows: impl IntoIterator<Item = [i64; COLUMNS]>) -> Result<SqlParameter> {
        let mut text = String::new();
        for (place, row) in rows.into_iter().enumerate() {
            if place == self.rows {
                return Err(invalid_data());
            }
            for (number, (_, width)) in row.into_iter().zip(self.columns) {
                let number = format!("{number:>width$}");
                if number.len() > width {
                    return Err(invalid_data());
                }
                text.push_str(&number);
            }
        }
        Ok(SqlParameter::Text(text))
    }
}

/// A few names in one text parameter, for a statement that only asks whether a row is among them.
pub(crate) fn names(names: impl IntoIterator<Item = impl std::fmt::Display>) -> SqlParameter {
    SqlParameter::Text(names.into_iter().fold(String::from("."), |text, name| format!("{text}{name}.")))
}

/// Whether `value`, a text, is one of the [`names`] in this parameter.
pub(crate) fn is_named(value: &str, parameter: &str) -> String {
    format!("CHARINDEX('.'+{value}+'.',{parameter})>0")
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAGES: NumbersInAText<2> = NumbersInAText::new(3, [("file_id", 5), ("page_id", 11)]);

    #[test]
    fn a_statement_finds_every_number_at_the_place_where_the_parameter_has_it() {
        let SqlParameter::Text(text) = PAGES.parameter([[1, 4144], [32_767, i64::from(i32::MAX)]]).unwrap() else {
            panic!("a text")
        };
        assert_eq!(text, "    1       414432767 2147483647");
        let relation = PAGES.relation("@P2");
        assert!(relation.contains("CONVERT(int,SUBSTRING(@P2,place.ordinal*16+1,5)) AS file_id"), "{relation}");
        assert!(relation.contains("CONVERT(int,SUBSTRING(@P2,place.ordinal*16+6,11)) AS page_id"), "{relation}");
        assert!(relation.contains("FROM(VALUES(0),(1),(2)) place(ordinal)"), "{relation}");
        assert!(relation.ends_with("WHERE place.ordinal*16<LEN(@P2))"), "{relation}");
        assert_eq!(&text[16..21], "32767");
        assert_eq!(PAGES.parameter([]).unwrap(), SqlParameter::Text(String::new()));
    }

    #[test]
    fn a_name_is_found_as_a_whole() {
        assert_eq!(names([5, 51]), SqlParameter::Text(".5.51.".into()));
        assert_eq!(names([0; 0]), SqlParameter::Text(".".into()));
        assert_eq!(is_named("w.name", "@P2"), "CHARINDEX('.'+w.name+'.',@P2)>0");
    }

    #[test]
    fn a_number_that_does_not_fit_is_never_taken_for_another_one() {
        assert!(PAGES.parameter([[100_000, 1]]).is_err());
        assert!(PAGES.parameter([[1, 1]; 4]).is_err(), "the statement has no place for it");
    }

    #[test]
    fn a_parameter_is_as_long_as_the_longest_text_that_needs_no_page() {
        let full = NumbersInAText::new(400, [("number", 10)]);
        let SqlParameter::Text(text) = full.parameter([[1]; 400]).unwrap() else { panic!("a text") };
        assert_eq!(text.len(), 4_000);
    }

    #[test]
    #[should_panic(expected = "SQL Server keeps a longer text in tempdb")]
    fn a_longer_parameter_is_refused() {
        NumbersInAText::new(401, [("number", 10)]);
    }
}
