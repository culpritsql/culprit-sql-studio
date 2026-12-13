//! Native result rows shared by the decoder and scripted cache reader.
use super::{STATISTICS, native_suffix};
use crate::value::{Rec, Val};
use culprit_mssql_knowledge::plan_cache::runtime::CachedRuntimeMetric;

pub(crate) fn row() -> Rec {
    let context = crate::grants::fixture::row();
    let mut fields = context.columns().map(|(name, value)| (name.to_string(), value.clone())).collect::<Vec<_>>();
    fields.push(("query_plan_hash".into(), Val::Text("0x0123456789ABCDEF".into())));
    for metric in CachedRuntimeMetric::ALL {
        for statistic in ["total", "last", "min", "max"] {
            fields.push((format!("{statistic}_{}", native_suffix(metric)), Val::Int(9_007_199_254_740_993)));
        }
    }
    Rec::of(&fields.iter().map(|(name, value)| (name.as_str(), value.clone())).collect::<Vec<_>>())
}

pub(crate) fn spill_columns() -> Vec<Rec> {
    STATISTICS.map(|statistic| Rec::of(&[("name", Val::Text(format!("{statistic}_spills")))])).into()
}
