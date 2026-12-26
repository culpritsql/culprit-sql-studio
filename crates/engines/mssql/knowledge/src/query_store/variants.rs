//! Permission and layout evidence for native query-variant relationships.
use crate::row::{NativeRow, integer};
use culprit_model::{Result, workload::QueryVariantFamily};
use culprit_protocol::CollectionStop;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Availability {
    Unsupported,
    Readable,
    Unavailable,
}

impl Availability {
    pub fn decode(row: &NativeRow, column: &str) -> Result<Self> {
        match integer(row, column)? {
            0 => Ok(Self::Unsupported),
            1 => Ok(Self::Readable),
            2 => Ok(Self::Unavailable),
            _ => Err(crate::row::invalid_data()),
        }
    }
    pub fn native_property(self) -> &'static str {
        match self {
            Self::Unsupported => "unsupported_native_version",
            Self::Readable => "native_view_readable",
            Self::Unavailable => "visibility_unverified",
        }
    }
}

pub fn decode(row: &NativeRow) -> Result<Option<QueryVariantFamily>> {
    if row.str("family_variant_id").is_none() {
        if row.columns().any(|(name, _)| {
            (name.starts_with("parent_") || name.starts_with("dispatcher_")) && row.str(name).is_some()
        }) {
            return Err(CollectionStop::SourceChanged.error());
        }
        return Ok(None);
    }
    // Query Store can remove the parent or its dispatcher plan before the variant. Then nobody knows the family.
    if ["parent_context_settings_id", "dispatcher_query_id"].into_iter().any(|name| row.str(name).is_none()) {
        return Ok(None);
    }
    let decode = || {
        let variant = super::identity::query_identity(row)?;
        if variant.query_id != integer(row, "family_variant_id")?.to_string() {
            return Err(CollectionStop::SourceChanged.error());
        }
        let parent = super::identity::prefixed_query_identity(row, "parent_")?;
        if parent.query_id != integer(row, "dispatcher_query_id")?.to_string() {
            return Err(CollectionStop::SourceChanged.error());
        }
        let dispatcher = super::identity::plan_identity_for_query(row, "dispatcher_", parent.clone())?
            .ok_or_else(|| CollectionStop::SourceChanged.error())?;
        let family = QueryVariantFamily { variant, parent, dispatcher };
        family.is_valid().then_some(family).ok_or_else(|| CollectionStop::SourceChanged.error())
    };
    decode().map(Some).map_err(|_| CollectionStop::SourceChanged.error())
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::row::Val;

    #[test]
    fn variant_layout_needs_a_native_permission_answer() {
        let read = |value| Availability::decode(&NativeRow::of(&[("variants", value)]), "variants");
        assert_eq!(read(Val::Int(0)).unwrap(), Availability::Unsupported);
        assert_eq!(read(Val::Int(1)).unwrap(), Availability::Readable);
        assert_eq!(read(Val::Int(2)).unwrap(), Availability::Unavailable);
        assert!(read(Val::Int(3)).is_err());
        assert!(read(Val::Null).is_err());
    }
}
