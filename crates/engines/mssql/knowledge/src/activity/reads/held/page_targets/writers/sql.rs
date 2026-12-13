//! Finite original selectors. Native payload functions receive only checked request handles and byte offsets.
use super::*;

pub fn requests(metadata: bool, availability: crate::activity::reads::held::page_server_reads::Availability) -> String {
    let columns = if metadata {
        format!(
            ",{},{} AS request_page_server_read_capability,CONVERT(varchar(40),SYSDATETIME(),126) AS native_observed_at,0 AS no_current_request,CASE WHEN r.database_id=DB_ID() THEN 1 ELSE 5 END AS scope_basis,CAST(NULL AS bigint) AS transaction_id,CAST(NULL AS varchar(40)) AS transaction_start",
            crate::activity::reads::held::sql::request_columns(availability),
            crate::activity::reads::held::page_server_reads::CAPABILITY,
        )
    } else {
        String::new()
    };
    requests::participant_query(
        &columns,
        if metadata { "LEFT JOIN sys.dm_exec_sessions b ON b.session_id=r.blocking_session_id" } else { "" },
    )
}

pub(super) fn payload_selectors(focus: &WriterLookup, before: &BTreeMap<usize, RequestPoint>) -> Result<String> {
    let mut xml = String::from("<writers>");
    let mut count = 0;
    for (index, selected) in focus.candidates.iter().enumerate() {
        let point = before.get(&index).ok_or_else(invalid_data)?;
        if point.record.is_none() {
            continue;
        }
        let Some((_, Some(plan))) = point.check.identities(&point.check) else { continue };
        let locator = RequestLocator::from_identity(&selected.statement_identity).ok_or_else(invalid_data)?;
        let request = selected.key.request.as_ref().ok_or_else(invalid_data)?;
        xml.push_str(&format!("<row ordinal=\"{index}\" session=\"{}\" login=\"{}\" request=\"{}\" started=\"{}\" handle=\"{}\" begin=\"{}\" end=\"{}\" database=\"{}\" plan=\"{}\"/>",selected.key.session.id,crate::sql_time::native_time(&selected.key.session.generation)?,request.id,crate::sql_time::native_time(&request.generation)?,locator.handle,locator.start,locator.end,locator.database,plan.id));
        count += 1;
    }
    xml.push_str("</writers>");
    Ok(if count == 0 { String::new() } else { xml })
}

pub fn payloads() -> String {
    crate::activity::reads::held::participants::payloads::query(
        crate::activity::reads::held::participants::payloads::Kind::Writers,
    )
}
