use super::explanation;
use culprit_model::redact::redact_message_values;

/// The title and the explanation of an entry that somebody looks up.
fn said(code: Option<&str>) -> [String; 2] {
    let (title, explanation, _) = explanation(code, Some("Repl"), "Error");
    [title, explanation].map(|text| text.as_str().to_owned())
}

#[test]
fn an_entry_without_words_of_its_own_names_its_code_and_who_wrote_it() {
    let written_by = "The part Repl of the server wrote the entry, with the priority Error.";
    let [title, explanation] = said(Some("MY-010584"));
    assert_eq!(title, "Code MY-010584 in the server’s log");
    assert!(explanation.starts_with("Culprit doesn't know the code MY-010584."), "{explanation}");
    assert!(explanation.ends_with(written_by), "{explanation}");
    assert_eq!(said(None)[0], "Unclassified native diagnostic");
    assert!(said(None)[1].ends_with(written_by));
}

/// A report hides the digits of a text that can be a value. A code without its digits is of no use to anybody.
#[test]
fn a_report_shows_the_whole_code() {
    for code in ["MY-010584", "MY-012872"] {
        let (title, explanation, investigation) = explanation(Some(code), None, "Error");
        for text in [title, explanation, investigation] {
            let mut shown = text.into_message();
            redact_message_values(&mut shown, &|_| "hidden".into());
            assert!(shown.render().contains(code), "{}", shown.render());
        }
    }
}

/// Somebody who gets an incident because of one entry reads why one was enough.
#[test]
fn a_code_that_is_an_alarm_on_its_own_says_what_it_means() {
    for (code, means) in [
        ("MY-010237", "data may be damaged"),
        ("MY-012872", "the server crashed"),
        ("MY-013132", "the disk or a table has no space left"),
        ("MY-010134", "the server ran out of memory"),
    ] {
        let [title, explanation] = said(Some(code));
        assert_eq!(title, format!("Code {code} in the server’s log"));
        assert!(explanation.starts_with(&format!("The code {code} says that {means}.")), "{explanation}");
    }
}
