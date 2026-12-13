//! SQL Server statement offsets address the complete original batch in UTF-16 bytes.

#[derive(Clone, Copy)]
pub struct BatchSlice {
    pub source_bytes: usize,
    pub start_bytes: u32,
    pub end_bytes: i32,
}

pub enum BatchSliceError {
    Empty,
    Invalid,
}

impl BatchSlice {
    pub fn statement(self, text: &str) -> Result<String, BatchSliceError> {
        let utf16 = text.encode_utf16().collect::<Vec<_>>();
        let bytes = utf16.len() * 2;
        if self.source_bytes != bytes {
            return Err(BatchSliceError::Invalid);
        }
        let start = self.start_bytes as usize / 2;
        let end = match self.end_bytes {
            -1 => utf16.len(),
            offset if offset >= 0 && offset as usize <= bytes => (offset as usize / 2 + 1).min(utf16.len()),
            _ => return Err(BatchSliceError::Invalid),
        };
        let selected = utf16.get(start..end).ok_or(BatchSliceError::Invalid)?;
        let statement = String::from_utf16(selected).map_err(|_| BatchSliceError::Invalid)?;
        if statement.trim().is_empty() { Err(BatchSliceError::Empty) } else { Ok(statement) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_slice_uses_utf16_and_checks_the_complete_prefix() {
        let text = "SELECT N'😀';SELECT 1";
        let prefix = "SELECT N'😀';";
        let slice = BatchSlice {
            source_bytes: text.encode_utf16().count() * 2,
            start_bytes: (prefix.encode_utf16().count() * 2) as u32,
            end_bytes: -1,
        };
        assert_eq!(slice.statement(text).ok().as_deref(), Some("SELECT 1"));
        assert!(slice.statement(prefix).is_err());
    }
}
