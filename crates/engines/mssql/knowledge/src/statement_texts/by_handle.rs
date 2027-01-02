//! The texts that an earlier read named by their handles, without a table in tempdb.
//!
//! A read about waits for a page can be about a page of tempdb. If it needed one there itself, it would wait in the same
//! queue, and end without an answer just when somebody needs it. So each text comes in a parameter of its own, and the
//! caller lists the modules.
use super::*;
use crate::activity::reads::sql::NO_SPOOLS;

/// The numbers of a record, in their order. Each has this many characters, and the handle comes after them.
const NUMBERS: [&str; 5] = ["begins", "ends", "largest", "module_database", "module"];
const DIGITS: usize = 11;
const LONGEST_HANDLE: usize = 130;
/// So many characters of a record come before its handle.
#[cfg(any(test, feature = "native-test-support"))]
pub const BEFORE_THE_HANDLE: usize = NUMBERS.len() * DIGITS;

/// The parameter after those of the texts: the modules among them.
const MODULES: usize = MAX_TEXTS + 1;

impl WantedText {
    /// `None` for the last batch of an idle session, which has no handle yet.
    fn record(&self) -> Option<String> {
        let Source::Handle(handle) = &self.source else { return None };
        let (database, module) = mssql_module_of_handle(handle).unwrap_or_default();
        let Self { start, end, largest, .. } = self;
        Some(format!("{start:>DIGITS$}{end:>DIGITS$}{largest:>DIGITS$}{database:>DIGITS$}{module:>DIGITS$}{handle}"))
    }

    fn module(&self) -> Option<&str> {
        let Source::Handle(handle) = &self.source else { return None };
        handle.starts_with("03").then_some(handle)
    }
}

pub(crate) fn query() -> String {
    texts(changing_modules::name_in_this_database!("t.module"))
}

/// The same for a caller that doesn't show what a module is called. So nobody needs the right to see its name.
pub(crate) fn query_without_names() -> String {
    texts("CAST(NULL AS nvarchar(257))")
}

fn texts(name: &str) -> String {
    let records = (0..MAX_TEXTS).map(|at| format!("({at},@P{})", at + 1)).collect::<Vec<_>>().join(",");
    let number = |(at, name)| format!("CONVERT(int,SUBSTRING(wanted.record,{},{DIGITS})) AS {name}", at * DIGITS + 1);
    let numbers = NUMBERS.into_iter().enumerate().map(number).collect::<Vec<_>>().join(",");
    format!(
        r#"{probe}SET LOCK_TIMEOUT {SHORT_LOCK_WAIT_MS};
SELECT /* culprit */ t.ordinal,ISNULL({why_not},CASE WHEN t.largest=0 THEN 'not-collected' END) AS missing,
 x.encrypted,part.bytes,CAST(NULL AS varchar(130)) AS last_handle,CAST(NULL AS int) AS last_database,
 CASE WHEN t.module_database=DB_ID() THEN {name} END AS module_name,
 {PAYLOAD}
FROM(VALUES{records}) wanted(ordinal,record)
CROSS APPLY(SELECT wanted.ordinal,{numbers},
 CONVERT(varchar({LONGEST_HANDLE}),SUBSTRING(wanted.record,{handle_begins},{LONGEST_HANDLE})) AS handle) t
OUTER APPLY sys.dm_exec_sql_text(CASE WHEN t.largest>0 AND {readable} THEN CONVERT(varbinary(64),t.handle,2) END) x
{PART}
WHERE wanted.record IS NOT NULL
{NO_SPOOLS};
SET LOCK_TIMEOUT {LOCK_WAIT_AFTER_A_GUARD_MS}"#,
        handle_begins = NUMBERS.len() * DIGITS + 1,
        probe = changing_modules::probe_listed(&format!("@P{MODULES}")),
        readable = changing_modules::readable("t.handle"),
        why_not = changing_modules::why_not("t.handle"),
    )
}

/// The same as [`statement_texts`] for texts that all have a handle. Any other one is answered as missing.
pub(crate) async fn texts_by_handle<R: SqlServerSession>(
    reader: &mut R,
    wanted: &[WantedText],
) -> Result<StatementTexts> {
    answers(reader, wanted, &query()).await
}

/// One text alone. Its answer never names the module.
pub(crate) async fn text_without_names<R: SqlServerSession>(
    reader: &mut R,
    wanted: WantedText,
) -> Result<std::result::Result<String, PayloadUnavailable>> {
    let read = answers(reader, &[wanted], &query_without_names()).await?;
    Ok(read.texts.into_iter().next().ok_or_else(invalid_data)?.text)
}

async fn answers<R: SqlServerSession>(reader: &mut R, wanted: &[WantedText], sql: &str) -> Result<StatementTexts> {
    let asked = distinct(wanted);
    let mut remaining = MOST_QUERIES;
    let read = ask(reader, &asked, sql, one_for_each(&asked), &mut remaining).await?;
    Ok(restore_order(wanted, &asked, read))
}

/// The statement for these texts with its parameters.
#[cfg(any(test, feature = "native-test-support"))]
pub(crate) fn question(wanted: &[WantedText]) -> (String, Vec<SqlParameter>) {
    (query(), one_for_each(&distinct(wanted)))
}

fn one_for_each(asked: &Order<'_>) -> Vec<SqlParameter> {
    let mut parameters = vec![SqlParameter::NullText; MAX_TEXTS];
    for (text, ordinal) in asked {
        if let Some(record) = text.record() {
            parameters[*ordinal] = SqlParameter::Text(record);
        }
    }
    let modules = asked.keys().filter_map(|text| text.module()).collect::<BTreeSet<_>>();
    parameters.push(SqlParameter::Text(modules.into_iter().map(|module| format!("{module}.")).collect()));
    parameters
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::activity::reads::held::fixture::PROCEDURE;

    /// The statement cuts each record at the same places.
    #[test]
    fn each_text_has_a_parameter_and_the_modules_are_listed_once() {
        let of = |handle: &str, start, end| WantedText {
            source: Source::Handle(handle.into()),
            start,
            end,
            largest: 16_384,
        };
        let module = format!("{PROCEDURE}{}", "00".repeat(56));
        let wanted = [of("02AB", 0, -1), of(&module, 40, 96), of(&module, 100, i32::MAX)];
        let parameters = one_for_each(&distinct(&wanted));
        assert_eq!(parameters.len(), MODULES);
        let text = |at: usize| match &parameters[at] {
            SqlParameter::Text(text) => text.as_str(),
            other => panic!("{other:?}"),
        };
        assert_eq!(text(0), format!("{:>11}{:>11}{:>11}{:>11}{:>11}02AB", 0, -1, 16_384, 0, 0));
        assert_eq!(&text(1)[55..], module);
        assert_eq!(text(1)[33..55].split_whitespace().count(), 2, "its database and its number: {}", text(1));
        assert_eq!(parameters[3], SqlParameter::NullText);
        assert_eq!(text(MAX_TEXTS), format!("{module}."));
        let sql = query();
        assert!(
            sql.contains("SUBSTRING(wanted.record,56,130)")
                && sql.contains("SUBSTRING(wanted.record,45,11)) AS module")
        );
        assert!(sql.contains(&format!("({},@P{MAX_TEXTS})", MAX_TEXTS - 1)), "{sql}");
        let objects = |sql: &str| sql.contains("sys.objects");
        assert_eq!((objects(&sql), objects(&query_without_names())), (true, false));
    }
}
