//! Compare the compact native census with the independent oracle and real published rows.
mod oracle;
use super::*;
use culprit_model::ComponentVersion;

const MAX_COHORTS_PER_QUERY: usize = 32;

pub(crate) struct RawBatch {
    pub request: QueryRequest,
    pub expected: Vec<Vec<Value>>,
    pub cases: std::ops::Range<usize>,
    pub row_count: usize,
}
pub(super) async fn assert_raw_cohorts(emulator: &Emulator, analyzer: &ComponentVersion, rules: &str) {
    let batches = raw_batches(analyzer, rules);
    let cases = batches.iter().map(|batch| batch.cases.len()).sum::<usize>();
    let rows = batches.iter().map(|batch| batch.row_count).sum::<usize>();
    let answered = join_all(batches.into_iter().map(async |RawBatch { request, expected, .. }| {
        (emulator.query(request).await.expect("bounded raw census request").rows, expected)
    }));
    for (actual, expected) in answered.await {
        assert_eq!(actual, expected, "compact KQL must match the independent oracle in every complete cohort batch");
    }
    eprintln!("Owned emulator compact census matched {cases} raw cohorts ({rows} rows)");
    assert_nonnull_signatures(emulator).await;
}
pub(crate) fn raw_batches(analyzer: &ComponentVersion, rules: &str) -> Vec<RawBatch> {
    oracle::cohorts()
        .chunks(MAX_COHORTS_PER_QUERY)
        .enumerate()
        .map(|(batch, cohorts)| raw_batch(batch * MAX_COHORTS_PER_QUERY, cohorts, analyzer, rules))
        .collect()
}
fn raw_batch(first_case: usize, cohorts: &[Vec<oracle::Row>], analyzer: &ComponentVersion, rules: &str) -> RawBatch {
    let mut records = Vec::new();
    let mut expected = Vec::new();
    for (offset, rows) in cohorts.iter().enumerate() {
        let case = first_case + offset;
        records.extend(rows.iter().map(|row| literals(case, row)));
        for (key, flags) in oracle::expected(rows) {
            let mut values = key_values(case, key);
            values.extend([json!(flags.selected), json!(flags.first)]);
            expected.push(values);
        }
    }
    let mut foreign_analyzer = (*analyzer).clone();
    foreign_analyzer.component.push_str("-oracle-foreign");
    let foreign_analyzer = serde_json::to_string(&foreign_analyzer).unwrap();
    let analyzer = serde_json::to_string(analyzer).unwrap();
    let foreign_rules = serde_json::to_string(&format!("{rules}-oracle-foreign")).unwrap();
    let rules = serde_json::to_string(rules).unwrap();
    let query = format!(
        r#"let Rows=datatable(ResourceId:string,TargetId:string,OriginalScopeId:string,OriginalSource:string,EpisodeId:string,ControllerVersion:long,Revision:decimal,RevisionId:string,OriginalRecordedAt:datetime,Lifecycle:string,OriginalReference:dynamic,RecordedAt:datetime,OracleAnalyzer:bool,OracleRules:bool,AnalysisId:string,DetailSha256:string,InputReadComplete:bool)
[
{}
]
| extend Analyzer=iff(OracleAnalyzer,dynamic({analyzer}),dynamic({foreign_analyzer})),RulesVersion=iff(OracleRules,{rules},{foreign_rules}),OutputCoverage=dynamic({{}}),OutputLimitations=dynamic([]),FindingEvaluations=dynamic([]),ChangeEvaluations=dynamic([]),ContextIssues=dynamic([]),OriginalObservedFrom=datetime(2020-01-01),OriginalObservedUntil=datetime(2020-01-02),CollectedUntil=datetime(2020-01-02),InputReferences=dynamic([]),AnalysisOrigin="collected",Language="en";
FriendlySmokeEpisodeCensus(Rows) | project ResourceId,TargetId,OriginalScopeId,OriginalSource,EpisodeId,ControllerVersion,SelectedInterpretation,HasFirstOriginal
| sort by ResourceId asc,TargetId asc,OriginalScopeId asc,OriginalSource asc,EpisodeId asc,ControllerVersion asc"#,
        records.join(",\n")
    );
    let mut columns = ["ResourceId", "TargetId", "OriginalScopeId", "OriginalSource", "EpisodeId"]
        .into_iter()
        .map(|name| Column { column_name: name.into(), column_type: "string".into() })
        .collect::<Vec<_>>();
    columns.extend([
        Column { column_name: "ControllerVersion".into(), column_type: "long".into() },
        Column { column_name: "SelectedInterpretation".into(), column_type: "bool".into() },
        Column { column_name: "HasFirstOriginal".into(), column_type: "bool".into() },
    ]);
    RawBatch {
        request: QueryRequest {
            text: query,
            parameters: BTreeMap::new(),
            columns,
            row_limit: 10_000,
            byte_limit: culprit_store_adx::response::MAX_RESPONSE_BYTES,
        },
        expected,
        cases: first_case..first_case + cohorts.len(),
        row_count: records.len(),
    }
}

fn key_values(case: usize, key: oracle::Key) -> Vec<Value> {
    vec![
        json!(format!("oracle-case-{case:03}-resource-{}", key[0])),
        json!(format!("target-{}", key[1])),
        json!(format!("scope-{}", key[2])),
        json!(format!("source-{}", key[3])),
        json!(format!("episode-{}", key[4])),
        json!(u64::from(key[5]) + 1),
    ]
}
fn literals(case: usize, row: &oracle::Row) -> String {
    let mut values = key_values(case, row.key).iter().map(Value::to_string).collect::<Vec<_>>();
    values.extend([
        row.revision.map(|value| format!("decimal({value}.0)")).unwrap_or_else(|| "decimal(null)".into()),
        serde_json::to_string(row.original_id).unwrap(),
        clock(row.original_at),
        serde_json::to_string(row.lifecycle).unwrap(),
        format!("dynamic({})", row.reference),
        clock(row.recorded_at),
        row.analyzer_matches.to_string(),
        row.rules_match.to_string(),
        serde_json::to_string(row.analysis).unwrap(),
        serde_json::to_string(row.detail).unwrap(),
        row.input_complete.to_string(),
    ]);
    values.join(",")
}
fn clock(seconds: Option<u32>) -> String {
    let Some(seconds) = seconds else {
        return "datetime(null)".into();
    };
    let start = chrono::DateTime::parse_from_rfc3339("2020-01-01T00:00:00Z").unwrap();
    format!("datetime({})", (start + chrono::Duration::seconds(i64::from(seconds))).to_rfc3339())
}
async fn assert_nonnull_signatures(emulator: &Emulator) {
    let values = emulator.values(r#"datatable(RevisionId:string,OriginalRecordedAt:datetime,Lifecycle:string,OriginalReference:string)
["",datetime(null),"","", "null",datetime(null),"","", "",datetime(2020-01-01),"","", "a,b",datetime(null),"c","d", "a",datetime(null),"b,c","d", "a\"\\\n",datetime(null),"c","d"]
| project Signature=FriendlySmokeOriginalSignature(RevisionId,OriginalRecordedAt,Lifecycle,OriginalReference)"#.into(), BTreeMap::new(), vec![Column { column_name: "Signature".into(), column_type: "string".into() }]).await;
    let mut originals = std::collections::BTreeSet::new();
    for row in values {
        let signature = row[0].as_str().unwrap();
        let decoded: Value = serde_json::from_str(signature).unwrap();
        assert_eq!(decoded.as_array().unwrap().len(), 4);
        assert!(originals.insert(signature.to_owned()), "typed original classes must not collide or disappear");
    }
    assert_eq!(originals.len(), 6);
    let values = emulator.values(r#"datatable(InputReadComplete:bool,OutputCoverage:dynamic)
[bool(null),dynamic(null), false,dynamic(null), bool(null),dynamic({})]
| project Signature=FriendlySmokeInterpretationSignature("","",InputReadComplete,OutputCoverage,dynamic(null),dynamic(null),dynamic(null),dynamic(null),datetime(null),datetime(null),dynamic(null),"","")"#.into(),BTreeMap::new(),vec![Column { column_name: "Signature".into(), column_type: "string".into() }]).await;
    let mut interpretations = std::collections::BTreeSet::new();
    for row in values {
        let signature = row[0].as_str().unwrap();
        let decoded: Value = serde_json::from_str(signature).unwrap();
        assert_eq!(decoded.as_array().unwrap().len(), 13);
        assert!(
            interpretations.insert(signature.to_owned()),
            "NULL and empty typed interpretation classes must remain distinct"
        );
    }
    assert_eq!(interpretations.len(), 3);
    eprintln!("Owned emulator original/interpretation signatures kept all nullable and escaped classes");
}

pub(super) async fn assert_published_counts(emulator: &Emulator, asof: &str) {
    let rows = format!("let Rows=materialize(FriendlySmokeEpisodeRows({EVERY_EPISODE},datetime({asof})));");
    // The proof of what is there: an analysis with rows missing hides what isn't newer than it.
    let shown = format!(
        "{rows}let Census=materialize(FriendlySmokeEpisodeCensus(Rows));let Since=toscalar(Census | summarize min(LastShownAt));Census | lookup kind=leftouter (FriendlySmokeIncompleteIncidents(Since,datetime({asof}))) on ResourceId | extend Selected=SelectedInterpretation and (isnull(LastIncompleteAt) or LastIncompleteAt < LastShownAt)"
    );
    let query = format!(
        "{shown} | summarize Originals=count(),Selected=countif(Selected),Missing=countif(Selected and not(HasFirstOriginal))"
    );
    let counts = emulator.values(
        query,
        BTreeMap::new(),
        ["Originals", "Selected", "Missing"]
            .into_iter()
            .map(|name| Column { column_name: name.into(), column_type: "long".into() })
            .collect(),
    );
    let originals =
        format!("{rows}Rows | distinct ResourceId,TargetId,OriginalScopeId,OriginalSource,EpisodeId,ControllerVersion");
    let heads = format!("FriendlySmokeHeads({EVERY_EPISODE},datetime({asof}))");
    let missing = format!(
        "FriendlySmokeHeads({EVERY_EPISODE},datetime({asof})) | join kind=leftanti (FriendlySmokeConsistentOriginals({EVERY_EPISODE},datetime({asof})) | where Revision == todecimal(1) | distinct ResourceId,TargetId,OriginalScopeId,OriginalSource,EpisodeId,ControllerVersion) on ResourceId,TargetId,OriginalScopeId,OriginalSource,EpisodeId,ControllerVersion"
    );
    let first_columns: Vec<Column> = [
        ("ResourceId", "string"),
        ("TargetId", "string"),
        ("OriginalScopeId", "string"),
        ("OriginalSource", "string"),
        ("EpisodeId", "string"),
        ("ControllerVersion", "long"),
        ("OriginalRecordedAt", "datetime"),
    ]
    .into_iter()
    .map(|(name, kind)| Column { column_name: name.into(), column_type: kind.into() })
    .collect();
    let consistent_first = emulator.values(
        format!(
            "FriendlySmokeConsistentOriginals({EVERY_EPISODE},datetime({asof})) | where Revision == todecimal(1) | project ResourceId,TargetId,OriginalScopeId,OriginalSource,EpisodeId,ControllerVersion,OriginalRecordedAt | sort by ResourceId asc,TargetId asc,OriginalScopeId asc,OriginalSource asc,EpisodeId asc,ControllerVersion asc"
        ),
        BTreeMap::new(),
        first_columns.clone(),
    );
    let legacy_first = emulator.values(
            format!(
                "{rows}Rows | join kind=leftsemi (FriendlySmokeConsistentOriginalKeys(Rows)) on ResourceId,TargetId,OriginalScopeId,OriginalSource,EpisodeId,ControllerVersion,Revision | where Revision == todecimal(1) | distinct ResourceId,TargetId,OriginalScopeId,OriginalSource,EpisodeId,ControllerVersion,OriginalRecordedAt | sort by ResourceId asc,TargetId asc,OriginalScopeId asc,OriginalSource asc,EpisodeId asc,ControllerVersion asc"
            ),
            BTreeMap::new(),
            first_columns,
        );
    let (counts, originals, heads, missing, consistent_first, legacy_first) = tokio::join!(
        counts,
        count(emulator, &originals),
        count(emulator, &heads),
        count(emulator, &missing),
        consistent_first,
        legacy_first
    );
    assert_eq!(
        counts,
        vec![vec![json!(originals), json!(heads), json!(missing)]],
        "compact census must match genuine published heads and first-original keys"
    );
    assert_eq!(
        consistent_first, legacy_first,
        "single-pass ConsistentOriginals must preserve exact first-observation clocks"
    );
    eprintln!("Owned emulator compact census matched genuine published head/first counts");
}

#[test]
fn raw_census_batches_fit_actual_query_contract_and_keep_every_cohort_row_and_expected_class() {
    let batches = raw_batches(
        &culprit_model::ComponentVersion::package("controlled-gold-analyzer", "1", None),
        "controlled-rules-1",
    );
    assert!(batches.len() > 1, "the complete corpus cannot fit in one bounded query");
    let mut case_ids = Vec::new();
    let mut rows = 0;
    let mut expected_classes = 0;
    for batch in batches {
        assert!(
            !batch
                .request
                .encode("CulpritFixture", "Culprit.Delivery;raw-census-contract")
                .expect("every actual emulator batch must satisfy the production request owner")
                .is_empty()
        );
        let prefix = format!("oracle-case-{:03}-", batch.cases.start);
        assert!(batch.request.text.contains(&prefix) || batch.cases.start == 0);
        for expected in &batch.expected {
            let resource = expected[0].as_str().unwrap();
            let (case, _) = resource.strip_prefix("oracle-case-").unwrap().split_once('-').unwrap();
            assert!(
                batch.cases.contains(&case.parse::<usize>().unwrap()),
                "expected classes keep their original global cohort IDs"
            );
        }
        assert!(
            batch.expected.windows(2).all(|pair| {
                let key = |row: &[Value]| row[..6].iter().map(Value::to_string).collect::<Vec<_>>();
                key(&pair[0]) <= key(&pair[1])
            }),
            "each batch keeps the native key sort order used by its independent oracle"
        );
        case_ids.extend(batch.cases);
        rows += batch.row_count;
        expected_classes += batch.expected.len();
    }
    assert_eq!(case_ids, (0..166).collect::<Vec<_>>(), "each global cohort appears once without splitting its episode");
    assert_eq!(rows, 315);
    assert_eq!(expected_classes, 171);
}
