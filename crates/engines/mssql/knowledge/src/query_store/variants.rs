//! Permission and layout evidence for native query-variant relationships.
use crate::row::{NativeRow, integer};
use culprit_model::Result;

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
