//! Exercise the generated status census with a real published resource and controlled latest-header ties.
use super::*;

pub(super) async fn assert_census(emulator: &Emulator, commands: &[String], label: &str, asof: &str) {
    latest_epoch(emulator, commands).await;
    let columns = vec![
        Column { column_name: "State".into(), column_type: "string".into() },
        Column { column_name: "UnselectedIncidentHeads".into(), column_type: "long".into() },
        Column { column_name: "UnavailableFirstObservations".into(), column_type: "long".into() },
    ];
    let row = vec![json!("observed"), json!(0), json!(0)];
    let status = emulator.values(
        format!("FriendlySmokeStatus({label},datetime({asof}),3650d) | project State,UnselectedIncidentHeads,UnavailableFirstObservations"),
        BTreeMap::new(), columns.clone(),
    ).await;
    assert_eq!(
        status,
        vec![row.clone()],
        "one complete published head with its first original has no missing status census"
    );

    let status = matrix::copied(commands, "FriendlySmokeStatusRows", "FriendlySmokeStatusTiedHeaders");
    // Two analyses that end at the same moment. The state is that of the database, so it stays one row.
    let newest = matrix::copied(commands, "FriendlySmokeNewestAnalyses", "FriendlySmokeTiedAnalyses");
    let reads = "FriendlySmokeAnalysisReads(asof)";
    assert_eq!((newest.matches(reads).count(), status.matches("FriendlySmokeNewestAnalyses(asof)").count()), (1, 1));
    let tied = "(FriendlySmokeAnalysisReads(asof) | mv-expand CulpritTie=dynamic([\"\",\"-tied\"]) to typeof(string) | extend RangeId=strcat(RangeId,CulpritTie))";
    emulator.management(true, &newest.replacen(reads, tied, 1));
    let newest = format!("FriendlySmokeTiedAnalyses(datetime({asof}))");
    assert_eq!(count(emulator, &format!("{newest} | where IsNewest")).await, 1);
    assert_eq!(count(emulator, &format!("{newest} | where IsNewestOfSource")).await, 1);
    // The second one ends with more letters, so it's the newest by its ID. The status needs the one that has rows.
    let real = "(FriendlySmokeTiedAnalyses(asof) | extend RangeId=trim_end(\"-tied\",RangeId))";
    let status = status.replacen("FriendlySmokeNewestAnalyses(asof)", real, 1);
    emulator.management(true, &status);
    let tied = emulator.values(
        format!("FriendlySmokeStatusTiedHeaders(datetime({asof}),3650d) | project State,UnselectedIncidentHeads,UnavailableFirstObservations"),
        BTreeMap::new(), columns,
    ).await;
    assert_eq!(tied, vec![row], "one database is one row with the same exact selected/missing-first census");
}

async fn latest_epoch(emulator: &Emulator, commands: &[String]) {
    let sources = matrix::copied(commands, "FriendlySmokeSources", "FriendlySmokeRestartedSources");
    let reads = r#"datatable(ResourceId:string,ResourceKind:string,SourceId:string,LogicalSourceId:string,SourceName:string,IsRegular:bool,ReadAt:datetime)[
        "db","database","before","member","sessions",true,datetime(2020-01-01),
        "db","database","after","member","sessions",true,datetime(2020-01-02)]"#;
    let input = "FriendlySmokeReads(asof)";
    assert_eq!(sources.matches(input).count(), 1);
    emulator.management(true, &sources.replacen(input, reads, 1));
    let latest = r#"FriendlySmokeRestartedSources(datetime(2020-01-03)) | where SourceId == "after" and LastReadAt == datetime(2020-01-02)"#;
    assert_eq!(count(emulator, latest).await, 1, "status must join the analysis judged in the latest epoch");
}
