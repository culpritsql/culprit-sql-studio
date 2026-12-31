//! A client can leave and its batch can disappear before a catalog lookup finishes.
//! Read client SQL and the exact handle of each still-idle batch first. Module lookups
//! can need catalog reads and locks, so they spend only the remaining statement allowance.
use super::*;

pub(crate) fn client_query() -> String {
    format!(
        r#"{WANTED}{last_batches}END;
SELECT /* culprit */ t.ordinal,CASE WHEN t.session_id IS NULL OR idle.still=1 THEN
 CASE WHEN t.handle LIKE '03%' OR t.largest=0 THEN 'not-collected' END
 WHEN @refused=1 THEN 'restricted' ELSE 'missing' END AS missing,
 x.encrypted,part.bytes,
 CASE WHEN idle.still=1 THEN t.handle END AS last_handle,t.database_id AS last_database,
 CAST(NULL AS nvarchar(257)) AS module_name,
 {PAYLOAD}
FROM @text t
OUTER APPLY(SELECT 1 AS still FROM sys.dm_exec_sessions s WHERE t.handle IS NOT NULL AND {STILL_IDLE}) idle
OUTER APPLY sys.dm_exec_sql_text(CASE WHEN t.largest>0 AND {NO_MODULE} THEN CONVERT(varbinary(64),t.handle,2) END) x
{PART}
OPTION(MAXDOP 1,LOOP JOIN)"#,
        last_batches = last_batches(),
    )
}

/// Only the handle of a module begins with these two characters.
pub(crate) const NO_MODULE: &str = "t.handle NOT LIKE '03%'";

fn module(handle: &str) -> bool {
    handle.starts_with("03")
}

impl WantedText {
    /// An idle session may still identify its last client batch. Procedure handles require the later module read.
    pub(crate) fn can_read_client_text(&self) -> bool {
        self.largest > 0 && !matches!(&self.source, Source::Handle(handle) if module(handle))
    }
}

fn needs_module(wanted: &WantedText, captured: &StatementText) -> bool {
    match &wanted.source {
        Source::Handle(handle) => module(handle),
        Source::LastBatch { .. } => captured.code.as_ref().and_then(|code| code.for_the_server()).is_some_and(module),
    }
}

/// A second lookup of a last batch must still name the same code. A changed batch can
/// never supply the original SQL, even if its native clock happened to have the same value.
fn verified_detail(first: &StatementText, detail: StatementText) -> StatementText {
    if first.code == detail.code {
        return detail;
    }
    let reason = detail.text.err().unwrap_or(PayloadUnavailable::Missing);
    StatementText { text: Err(reason), module: None, code: first.code.clone() }
}

/// A single request for exactly what the original wait named. No catalog names or module retries.
pub(crate) async fn client_texts<R: SqlServerSession>(reader: &mut R, wanted: &[WantedText]) -> Result<StatementTexts> {
    let asked = distinct(wanted);
    let mut remaining = 1;
    let read = ask(reader, &asked, &client_query(), all_in_one(&asked), &mut remaining).await?;
    Ok(restore_order(wanted, &asked, read))
}

pub(crate) async fn participant_texts<R: SqlServerSession>(
    reader: &mut R,
    wanted: &[WantedText],
) -> Result<StatementTexts> {
    if wanted.iter().all(|text| matches!(&text.source, Source::Handle(handle) if module(handle))) {
        return statement_texts(reader, wanted).await;
    }
    let asked = distinct(wanted);
    let mut remaining = MOST_QUERIES;
    let mut captured = ask(reader, &asked, &client_query(), all_in_one(&asked), &mut remaining).await?;
    if captured.failed.is_none() {
        let mut modules = BTreeMap::new();
        for (&text, &position) in &asked {
            if needs_module(text, &captured.texts[position]) {
                modules.insert(text, modules.len());
            }
        }
        if !modules.is_empty() {
            let details = ask(reader, &modules, &query(), all_in_one(&modules), &mut remaining).await?;
            captured.failed = details.failed;
            for (text, at) in modules {
                let first = &mut captured.texts[asked[text]];
                *first = verified_detail(first, details.texts[at].clone());
            }
        }
    }
    Ok(restore_order(wanted, &asked, captured))
}
