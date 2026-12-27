use super::*;

#[test]
fn each_read_gets_its_own_rights_and_an_unknown_one_gets_none() {
    const NONE: &[DeclaredRight] = &[];
    const READS: [(&str, &[DeclaredRight]); 3] = [
        ("activity", &[DeclaredRight::everywhere("pg_read_all_stats")]),
        ("statistics", &[DeclaredRight::everywhere("SELECT")]),
        ("settings", NONE),
    ];
    for (recipe, rights) in READS.into_iter().chain([("stat", NONE), ("", NONE)]) {
        assert_eq!(rights_among(READS.into_iter(), recipe), rights, "{recipe}");
    }
}
