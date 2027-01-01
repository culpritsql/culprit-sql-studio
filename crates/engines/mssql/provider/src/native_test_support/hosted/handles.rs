//! Handles that a server made itself. A recording has invented ones, and a server ends a statement that asks it about those.
use super::scripted::recorded::Sent;
use crate::{
    conn::{MsClient, SessionKind, map_error, query_one},
    test_support::{OwnedSourceFixture, batch, connect},
};
use culprit_model::Result;
use culprit_mssql_knowledge::{sql_parameter::SqlParameter, statement_texts::BEFORE_THE_HANDLE};

/// What a request says of itself while it runs.
const ITS_OWN: &str = "SELECT /* culprit fixture */ CONVERT(varchar(130),sql_handle,2) AS sql_handle,\
                       CONVERT(varchar(130),plan_handle,2) AS plan_handle FROM sys.dm_exec_requests WHERE session_id=@@SPID";
/// The invented handles that are a parameter of their own have at least so many digits, and the hash of a query has fewer.
const FEWEST_DIGITS: usize = 64;

/// A text and its plan in the cache, by their digits alone.
#[derive(Clone, Debug)]
pub struct Handles {
    /// Where the text is now.
    pub of: &'static str,
    sql: String,
    plan: String,
}

impl Handles {
    /// Those of a batch that the cache still has, and then those of a batch and of a procedure that it had.
    pub async fn of(fixture: &OwnedSourceFixture) -> Result<[Self; 3]> {
        let login = fixture.connection_config(fixture.database(), "culprit-handles");
        let mut client = connect(&login, SessionKind::User).await?;
        batch(&mut client, &format!("CREATE OR ALTER PROCEDURE dbo.culprit_handles AS {ITS_OWN}")).await;
        let here = Self::after_a_run(&mut client, "a batch in the cache", &format!("{ITS_OWN} AND 1=1")).await?;
        let gone = Self::after_a_run(&mut client, "a batch that left the cache", &format!("{ITS_OWN} AND 2=2")).await?;
        let dropped = Self::after_a_run(&mut client, "a dropped procedure", "EXEC dbo.culprit_handles").await?;
        for Self { plan, .. } in [&gone, &dropped] {
            batch(&mut client, &format!("DBCC FREEPROCCACHE(0x{plan}) WITH NO_INFOMSGS")).await;
        }
        batch(&mut client, "DROP PROCEDURE dbo.culprit_handles").await;
        client.close().await.map_err(map_error)?;
        Ok([here, gone, dropped])
    }

    /// The server knows the plan of a statement only after its first complete run.
    async fn after_a_run(client: &mut MsClient, of: &'static str, sql: &str) -> Result<Self> {
        query_one(client, sql).await.map_err(map_error)?;
        let row = query_one(client, sql).await.map_err(map_error)?;
        let [sql, plan] = ["sql_handle", "plan_handle"].map(|name| row.string(name));
        assert!(sql.len() >= FEWEST_DIGITS && plan.len() >= FEWEST_DIGITS, "no handles: {row:?}");
        Ok(Self { of, sql, plan })
    }

    /// The same statement about this text and this plan. `None` if it has no handle.
    pub fn put_into(&self, sent: &Sent) -> Option<Sent> {
        let mut asked = sent.clone();
        for (at, parameter) in asked.parameters.iter_mut().enumerate() {
            let SqlParameter::Text(text) = parameter else { continue };
            let is_a_plan = sent.sql.contains(&format!("plan_handle=CONVERT(varbinary(64),@P{},", at + 1));
            *text = if is_handle(text) {
                self.in_the_form_of(text, is_a_plan)
            } else if let Some(numbers) = numbers_of_a_record(text) {
                format!("{numbers}{}", self.sql)
            } else if is_a_list(text) {
                format!("{}.", self.sql)
            } else {
                self.put_into_attributes(text)
            };
        }
        (asked != *sent).then_some(asked)
    }

    /// The name of an attribute says what it is, so an invented handle can be as short as it likes there.
    fn put_into_attributes(&self, xml: &str) -> String {
        let mut before = "";
        let parts = xml.split('"').map(|part| {
            let is_a_plan = before.ends_with(" plan=") || before.ends_with("<plan handle=");
            let is_a_text = [" handle=", " sql="].iter().any(|name| before.ends_with(name));
            before = part;
            match (is_a_plan || is_a_text) && !part.is_empty() {
                true => self.in_the_form_of(part, is_a_plan),
                false => part.to_owned(),
            }
        });
        parts.collect::<Vec<_>>().join("\"")
    }

    fn in_the_form_of(&self, invented: &str, is_a_plan: bool) -> String {
        let digits = if is_a_plan { &self.plan } else { &self.sql };
        let prefix = if invented.starts_with("0x") { "0x" } else { "" };
        format!("{prefix}{digits}")
    }
}

/// What a record has before its handle.
fn numbers_of_a_record(text: &str) -> Option<&str> {
    let (numbers, handle) = text.split_at_checked(BEFORE_THE_HANDLE)?;
    (is_handle(handle) && numbers.bytes().all(|sign| sign == b' ' || sign == b'-' || sign.is_ascii_digit()))
        .then_some(numbers)
}

/// Handles with a point behind each.
fn is_a_list(text: &str) -> bool {
    text.strip_suffix('.').is_some_and(|handles| handles.split('.').all(is_handle))
}

/// The recording of one request has short ones, of the same four digits as its rows.
fn is_handle(text: &str) -> bool {
    let digits = text.strip_prefix("0x").unwrap_or(text);
    let is_short = ["AABB", "CCDD"].contains(&digits);
    is_short || digits.len() >= FEWEST_DIGITS && digits.bytes().all(|digit| digit.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_statement_gets_the_real_handle_of_each_text_and_of_each_plan_in_its_own_form() {
        let real = Handles { of: "a test", sql: "02".repeat(44), plan: "06".repeat(44) };
        let (sql, plan) = (real.sql.as_str(), real.plan.as_str());
        let invented = "AB".repeat(64);
        let asks = |sql: &str, texts: &[String]| Sent {
            sql: sql.into(),
            parameters: texts.iter().cloned().map(SqlParameter::Text).collect(),
            row_limits: vec![1],
        };
        let compares = "r.sql_handle=CONVERT(varbinary(64),@P1,2) AND r.plan_handle=CONVERT(varbinary(64),@P2,1)";
        let asked = asks(compares, &[invented.clone(), format!("0x{invented}")]);
        assert_eq!(real.put_into(&asked), Some(asks(compares, &[sql.into(), format!("0x{plan}")])));
        let xml = |sql: &str, plan: &str| {
            [format!(
                "<rows><row ordinal=\"0\" handle=\"{sql}\" begin=\"4000\" plan=\"0x{plan}\"/><plan handle=\"{plan}\"/></rows>"
            )]
        };
        for of_a_text in [invented.as_str(), "AB12"] {
            assert_eq!(real.put_into(&asks("", &xml(of_a_text, "CCDD"))), Some(asks("", &xml(sql, plan))));
        }
        let numbers = format!("{:>1$}", 4_000, BEFORE_THE_HANDLE);
        let asked = asks("", &[format!("{numbers}{invented}"), format!("{invented}.{invented}.")]);
        assert_eq!(real.put_into(&asked), Some(asks("", &[format!("{numbers}{sql}"), format!("{sql}.")])));
        assert_eq!(real.put_into(&asks(compares, &["0x0123456789ABCDEF".into()])), None, "the hash of a query");
    }
}
