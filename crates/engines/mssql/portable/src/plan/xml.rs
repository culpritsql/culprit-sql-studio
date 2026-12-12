//! Reading XML: showplans, deadlock graphs, an IDE's data sources. roxmltree reads nested elements by recursion, and
//! so do the walks over what it returns, so a document nested deep enough exhausts the stack of whichever thread reads
//! it (an unoptimized build overflows 2 MiB at under 200 levels; a pasted file can nest thousands). Every reader goes
//! through [`read`], which refuses a document nested deeper than [`MAX_DEPTH`] before parsing it. Native builds
//! parse and walk on a thread sized for that depth. WebAssembly runs the same bounded operation synchronously; its
//! package supplies the matching stack budget without requiring operating-system threads.

#[cfg(feature = "plan-codecs")]
use super::XmlFailure;

/// The deepest element nesting read. A showplan's long predicates nest a few hundred levels at most.
pub const MAX_DEPTH: usize = 1024;

/// Maximum attributes allowed on a single XML element before parsing.
pub const MAX_XML_ATTRS_PER_ELEMENT: usize = 256;

/// Maximum total attributes allowed across a single XML document before parsing.
pub const MAX_XML_TOTAL_ATTRS: usize = 500_000;

/// A stack that fits [`MAX_DEPTH`] levels of parsing and walking in an unoptimized build, with room to spare.
#[cfg(all(feature = "plan-codecs", not(target_arch = "wasm32")))]
const STACK: usize = 32 * 1024 * 1024;

/// Parse `text` (no DTD) and hand the outcome to `walk`. Native builds use a thread sized for it. A document exceeding
/// [`culprit_model::plan::MAX_PLAN_BYTES`], [`MAX_DEPTH`], [`MAX_XML_ATTRS_PER_ELEMENT`], [`MAX_XML_TOTAL_ATTRS`], or
/// declaring a DTD reaches `walk` as a typed [`XmlFailure`] before `roxmltree` allocates.
#[cfg(feature = "plan-codecs")]
pub fn read<T: Send>(text: &str, walk: impl FnOnce(Result<roxmltree::Document<'_>, XmlFailure>) -> T + Send) -> T {
    let parse_and_walk = || {
        let doc =
            if let Err(failure) = check_xml_limits(text, MAX_DEPTH, MAX_XML_ATTRS_PER_ELEMENT, MAX_XML_TOTAL_ATTRS) {
                Err(failure)
            } else {
                let options = roxmltree::ParsingOptions { allow_dtd: false, ..roxmltree::ParsingOptions::default() };
                roxmltree::Document::parse_with_options(text, options).map_err(|error| {
                    let failure = XmlFailure::xml(error);
                    // roxmltree counts LF for positions, so a bare CR can shift both coordinates.
                    if text.match_indices('\r').any(|(index, _)| text.as_bytes().get(index + 1) != Some(&b'\n')) {
                        failure.without_position()
                    } else {
                        failure
                    }
                })
            };
        walk(doc)
    };
    #[cfg(target_arch = "wasm32")]
    {
        parse_and_walk()
    }
    #[cfg(not(target_arch = "wasm32"))]
    std::thread::scope(|scope| {
        // Starting a thread fails only when the system is out of threads or memory.
        let worker = std::thread::Builder::new()
            .name("culprit-xml".into())
            .stack_size(STACK)
            .spawn_scoped(scope, parse_and_walk)
            .unwrap_or_else(|e| panic!("could not start a thread to read XML: {e}"));
        worker.join().unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
}

/// Keep original coordinates unless accepting clipboard whitespace requires normalization.
pub(crate) fn document_text(text: &str) -> (&str, bool) {
    let without_bom = text.trim_start_matches('\u{feff}');
    let trimmed = without_bom.trim().trim_start_matches('\u{feff}').trim();
    let xml_whitespace = without_bom.trim_matches([' ', '\t', '\r', '\n']);
    // The parser accepts one leading BOM and XML whitespace, but a declaration must start the document.
    if trimmed != xml_whitespace
        || text.len() - without_bom.len() > '\u{feff}'.len_utf8()
        || (trimmed.starts_with("<?xml") && !without_bom.starts_with("<?xml"))
    {
        (trimmed, false)
    } else {
        (text, true)
    }
}

/// Single-pass non-recursive pre-check enforcing byte size, DTD refusal, element depth, and attribute caps
/// before allocating a parsed XML DOM.
#[cfg(feature = "plan-codecs")]
fn check_xml_limits(
    text: &str,
    max_depth: usize,
    max_attrs_per_element: usize,
    max_total_attrs: usize,
) -> Result<(), XmlFailure> {
    if text.len() > culprit_model::plan::MAX_PLAN_BYTES {
        return Err(XmlFailure::xml_limit());
    }
    let b = text.as_bytes();
    let mut depth = 0usize;
    let mut total_attrs = 0usize;
    let mut i = 0;
    let skip_to = |from: usize, end: &[u8]| -> usize {
        b[from..].windows(end.len()).position(|w| w == end).map_or(b.len(), |p| from + p + end.len())
    };
    while i < b.len() {
        if b[i] != b'<' {
            i += 1;
            continue;
        }
        let rest = &b[i..];
        if rest.starts_with(b"<!--") {
            i = skip_to(i + 4, b"-->");
        } else if rest.starts_with(b"<![CDATA[") {
            i = skip_to(i + 9, b"]]>");
        } else if rest.starts_with(b"<?") {
            i = skip_to(i + 2, b"?>");
        } else if rest.starts_with(b"</") {
            depth = depth.saturating_sub(1);
            i = skip_to(i + 2, b">");
        } else if rest.starts_with(b"<!") {
            return Err(XmlFailure::xml_dtd());
        } else {
            let mut j = i + 1;
            let mut quote = None;
            let mut tag_attrs = 0usize;
            while j < b.len() {
                match (quote, b[j]) {
                    (Some(q), c) if c == q => quote = None,
                    (None, b'"' | b'\'') => quote = Some(b[j]),
                    (None, b'=') => {
                        tag_attrs += 1;
                        total_attrs += 1;
                        if tag_attrs > max_attrs_per_element || total_attrs > max_total_attrs {
                            return Err(XmlFailure::xml_limit());
                        }
                    }
                    (None, b'>') => break,
                    _ => {}
                }
                j += 1;
            }
            if b.get(j.wrapping_sub(1)) != Some(&b'/') {
                depth += 1;
                if depth > max_depth {
                    return Err(XmlFailure::xml_depth());
                }
            }
            i = j + 1;
        }
    }
    Ok(())
}

/// Whether some element in `text` is nested more than `limit` deep: start tags open a level, end tags close one,
/// self-closing tags, comments, CDATA, processing instructions and declarations don't count.
pub fn nests_deeper_than(text: &str, limit: usize) -> bool {
    let b = text.as_bytes();
    let mut depth = 0usize;
    let mut i = 0;
    let skip_to = |from: usize, end: &[u8]| -> usize {
        b[from..].windows(end.len()).position(|w| w == end).map_or(b.len(), |p| from + p + end.len())
    };
    while i < b.len() {
        if b[i] != b'<' {
            i += 1;
            continue;
        }
        let rest = &b[i..];
        if rest.starts_with(b"<!--") {
            i = skip_to(i + 4, b"-->");
        } else if rest.starts_with(b"<![CDATA[") {
            i = skip_to(i + 9, b"]]>");
        } else if rest.starts_with(b"<?") {
            i = skip_to(i + 2, b"?>");
        } else if rest.starts_with(b"</") {
            depth = depth.saturating_sub(1);
            i = skip_to(i + 2, b">");
        } else if rest.starts_with(b"<!") {
            i = skip_to(i + 2, b">");
        } else {
            // A start tag: to its `>`, past quoted attribute values, which may hold `>` and `/`.
            let mut j = i + 1;
            let mut quote = None;
            while j < b.len() {
                match (quote, b[j]) {
                    (Some(q), c) if c == q => quote = None,
                    (None, b'"' | b'\'') => quote = Some(b[j]),
                    (None, b'>') => break,
                    _ => {}
                }
                j += 1;
            }
            if b.get(j.wrapping_sub(1)) != Some(&b'/') {
                depth += 1;
                if depth > limit {
                    return true;
                }
            }
            i = j + 1;
        }
    }
    false
}

#[cfg(feature = "plan-codecs")]
pub(super) const ENCODINGS: [(&str, &str); 2] =
    [("encoding=\"utf-16\"", "encoding=\"utf-8\""), ("encoding='utf-16'", "encoding='utf-8'")];

#[cfg(feature = "plan-codecs")]
pub(super) fn decode_input(input: &[u8]) -> Option<String> {
    use culprit_model::plan::MAX_PLAN_BYTES;
    type DecodeUnit = fn([u8; 2]) -> u16;
    let (bytes, unit): (&[u8], DecodeUnit) = match input {
        [0xFF, 0xFE, rest @ ..] => (rest, u16::from_le_bytes),
        [0xFE, 0xFF, rest @ ..] => (rest, u16::from_be_bytes),
        _ => {
            let utf8 = input.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(input);
            if utf8.len() > MAX_PLAN_BYTES {
                return None;
            }
            return std::str::from_utf8(utf8).ok().map(str::to_owned);
        }
    };
    if input.len() > MAX_PLAN_BYTES * 2 || !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut text = String::new();
    for decoded in char::decode_utf16(bytes.as_chunks::<2>().0.iter().copied().map(unit)) {
        let c = decoded.ok()?;
        if text.len() + c.len_utf8() > MAX_PLAN_BYTES {
            return None;
        }
        text.push(c);
    }
    Some(ENCODINGS.iter().fold(text, |text, &(old, new)| text.replacen(old, new, 1)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nesting_counts_elements_not_comments_cdata_or_self_closing_tags() {
        assert!(!nests_deeper_than("<a><b/><c x=\"1 > 0 / 2\"><d></d></c></a>", 3));
        assert!(nests_deeper_than("<a><b><c><d/></c></b></a>", 2));
        assert!(!nests_deeper_than("<a><!-- <b><c><d> --><![CDATA[<e><f>]]><?pi <g>?></a>", 1));
        assert!(!nests_deeper_than("<a></a><a></a><a></a>", 1), "siblings are not nesting");
    }

    #[cfg(feature = "plan-codecs")]
    #[test]
    fn a_document_nested_deeper_than_the_limit_is_an_error_not_a_stack_overflow() {
        let deep = format!("{}{}", "<a>".repeat(100_000), "</a>".repeat(100_000));
        // On a small stack, as a worker thread might have: the read runs on its own.
        let outcome = std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(move || read(&deep, |doc| doc.map(|d| d.descendants().count())))
            .unwrap()
            .join()
            .unwrap();
        assert_eq!(outcome.unwrap_err(), XmlFailure::xml_depth());

        let fits = format!("{}{}", "<a>".repeat(MAX_DEPTH), "</a>".repeat(MAX_DEPTH));
        let read_back = std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(move || read(&fits, |doc| doc.map(|d| d.descendants().count())))
            .unwrap()
            .join()
            .unwrap();
        assert_eq!(read_back, Ok(MAX_DEPTH + 1), "the deepest document read parses on any caller's stack");
    }

    #[cfg(feature = "plan-codecs")]
    #[test]
    fn input_decoding_keeps_complete_utf16_units_and_checks_size_before_allocation() {
        let xml = "<ShowPlanXML>é🦀</ShowPlanXML>";
        for little in [true, false] {
            let mut input = vec![];
            for unit in std::iter::once(0xfeff).chain(xml.encode_utf16()) {
                input.extend(if little { unit.to_le_bytes() } else { unit.to_be_bytes() });
            }
            assert_eq!(decode_input(&input).as_deref(), Some(xml));
            input.pop();
            assert!(decode_input(&input).is_none());
        }
        let mut oversized = vec![0; culprit_model::plan::MAX_PLAN_BYTES * 2 + 2];
        oversized[..2].copy_from_slice(&[0xff, 0xfe]);
        assert!(decode_input(&oversized).is_none());
    }

    #[cfg(feature = "plan-codecs")]
    #[test]
    fn xml_read_refuses_dtd_oversized_input_and_excessive_attribute_counts_before_parsing() {
        let dtd = r#"<!DOCTYPE ShowPlanXML [<!ENTITY ext SYSTEM "file:///etc/passwd">]><ShowPlanXML/>"#;
        let err = read(dtd, |doc| doc.map(|_| ())).unwrap_err();
        assert_eq!(err, XmlFailure::xml_dtd());
        for declaration in
            ["<!ELEMENT node ANY>", "<!ATTLIST node x CDATA #IMPLIED>", "<!NOTATION image SYSTEM 'private'>"]
        {
            assert_eq!(
                check_xml_limits(declaration, MAX_DEPTH, MAX_XML_ATTRS_PER_ELEMENT, MAX_XML_TOTAL_ATTRS),
                Err(XmlFailure::xml_dtd())
            );
        }

        let mut many_attrs = String::from("<ShowPlanXML");
        for i in 0..300 {
            many_attrs.push_str(&format!(" a{i}=\"1\""));
        }
        many_attrs.push_str("/>");
        assert!(read(&many_attrs, |doc| doc.map(|_| ())).is_err(), "300 attributes on one tag must be refused");
    }
}
