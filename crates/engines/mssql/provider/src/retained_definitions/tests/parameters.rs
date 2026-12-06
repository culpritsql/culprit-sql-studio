use super::*;

fn row(sql: Option<&str>, xml: &str) -> Rec {
    replace(
        &crate::cached_definitions::fixture::row(),
        &[
            ("query_hash", Val::Text("0x0123456789ABCDEF".into())),
            ("statement_start_offset", Val::Int(0)),
            ("statement_end_offset", Val::Int(-1)),
            ("source_text_bytes", sql.map_or(Val::Null, |sql| Val::Int((sql.encode_utf16().count() * 2) as i64))),
            ("text_prefix", sql.map_or(Val::Null, |sql| Val::Text(sql.into()))),
            ("text_complete", Val::Int(i64::from(sql.is_some()))),
            ("plan_bytes", Val::Int((xml.encode_utf16().count() * 2) as i64)),
            ("query_plan", Val::Text(xml.into())),
            ("execution_count", Val::Int(9_007_199_254_740_993)),
        ],
    )
}

mod full_batch;
