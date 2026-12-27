SELECT DISTINCT RangeId,toString(($JUDGED_READ)) AS JudgedRead,$IS_CONFIGURED AS ConfiguredRules,RecordedAt,AnalysisId,ConclusiveChecks
FROM $PUBLISHED WHERE isNotNull(AnalysisId)
