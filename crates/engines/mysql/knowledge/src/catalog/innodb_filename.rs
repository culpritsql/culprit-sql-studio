//! The native filename charset used by InnoDB's physical dictionary. The compact alphabet is the
//! database format documented in “Mapping of Identifiers to File Names” and used by both products.
use std::{collections::BTreeMap, fmt::Write, sync::LazyLock};

const SYMBOLS: &[u8] = b"0123456789@ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

struct CompactAlphabet {
    by_code: BTreeMap<[u8; 2], char>,
    by_character: BTreeMap<char, [u8; 2]>,
}

static COMPACT: LazyLock<CompactAlphabet> = LazyLock::new(|| {
    // Each line starts with the first code byte. The remaining columns follow SYMBOLS.
    // A dot denotes an unused pair. The entries are the native two-byte codes after the leading @.
    let mut by_code = BTreeMap::new();
    let mut by_character = BTreeMap::new();
    for row in include_str!("filename-charset.txt").lines() {
        let first = row.as_bytes()[0];
        for (&second, character) in SYMBOLS.iter().zip(row[2..].chars()) {
            if character != '.' {
                by_code.insert([first, second], character);
                by_character.insert(character, [first, second]);
            }
        }
    }
    CompactAlphabet { by_code, by_character }
});

pub(super) fn plain_filename_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

pub(super) fn reserved_device_name(name: &str) -> bool {
    if !matches!(name.len(), 3 | 4) {
        return false;
    }
    let upper = name.to_ascii_uppercase();
    matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || matches!(upper.as_bytes(), [b'C', b'O', b'M', b'1'..=b'9'] | [b'L', b'P', b'T', b'1'..=b'9'])
}

pub fn innodb_schema_path(name: &str) -> Option<String> {
    if name.is_empty() || name.starts_with("#mysql50#") {
        return None;
    }
    let mut path = String::new();
    for character in name.chars() {
        if matches!(character, '\0' | '/' | '\\') || u32::from(character) > 0xffff {
            return None;
        }
        if character.is_ascii() && plain_filename_byte(character as u8) {
            path.push(character);
        } else if let Some(code) = COMPACT.by_character.get(&character) {
            path.push('@');
            path.extend(code.iter().copied().map(char::from));
        } else {
            write!(path, "@{:04x}", u32::from(character)).ok()?;
        }
    }
    if reserved_device_name(name) {
        path.push_str("@@@");
    }
    Some(path)
}

pub(super) fn decode_component(name: &str) -> Option<String> {
    if let Some(reserved) = name.strip_suffix("@@@").filter(|base| reserved_device_name(base)) {
        return Some(reserved.to_owned());
    }
    let mut decoded = String::new();
    let mut remaining = name.as_bytes();
    while let Some((&first, rest)) = remaining.split_first() {
        if plain_filename_byte(first) {
            decoded.push(char::from(first));
            remaining = rest;
            continue;
        }
        if first != b'@' {
            return None;
        }
        let (pair, tail) = rest.split_at_checked(2)?;
        if let Some(character) = COMPACT.by_code.get(<&[u8; 2]>::try_from(pair).ok()?) {
            decoded.push(*character);
            remaining = tail;
            continue;
        }
        let (hex, tail) = rest.split_at_checked(4)?;
        if !hex.iter().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')) {
            return None;
        }
        let character = char::from_u32(u32::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()?)?;
        if matches!(character, '\0' | '/' | '\\') {
            return None;
        }
        decoded.push(character);
        remaining = tail;
    }
    (!decoded.is_empty()).then_some(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_compact_codes_are_complete_unique_and_round_trip_as_filename_components() {
        assert_eq!(COMPACT.by_code.len(), 1510);
        assert_eq!(COMPACT.by_character.len(), COMPACT.by_code.len());
        for (&character, &[first, second]) in &COMPACT.by_character {
            let code = format!("@{}{}", char::from(first), char::from(second));
            assert_eq!(innodb_schema_path(&character.to_string()).unwrap(), code);
            assert_eq!(decode_component(&code).unwrap(), character.to_string());
        }
        for (name, encoded) in [("café", "caf@0p"), ("aux", "aux@@@"), ("COM9", "COM9@@@"), ("#P#", "@0023P@0023")] {
            assert_eq!(innodb_schema_path(name).as_deref(), Some(encoded));
            assert_eq!(decode_component(encoded).as_deref(), Some(name));
        }
        for malformed in ["bogus@@@", "bad@00", "@d800", "@002f", "@0000"] {
            assert!(decode_component(malformed).is_none());
        }
    }
}
