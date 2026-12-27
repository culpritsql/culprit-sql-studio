SELECT RangeId,CaseId FROM (
    SELECT F.RangeId AS RangeId,CaseId,mapContains(JudgedFirst,CheckId) AND JudgedFirst[CheckId]<Turn AS IsJudgedBefore,
        row_number() OVER (PARTITION BY JudgedRead,CaseId ORDER BY IsJudgedBefore,Turn,RangeId) AS Place
    FROM (SELECT DISTINCT RangeId,CaseId,toString(CheckId) AS CheckId FROM CulpritFindingsV1 WHERE $STORED) AS F
    ALL INNER JOIN (
        SELECT JudgedRead,Analysis.1 AS Turn,Analysis.2 AS RangeId,JudgedFirst FROM (
            SELECT JudgedRead,groupArray((Turn,RangeId)) AS Analyses,minMap(mapFromArrays(Checks,arrayWithConstant(length(Checks),Turn))) AS JudgedFirst
            FROM (
                SELECT RangeId,JudgedRead,Turn,arrayDistinct(JSONExtract(ifNull(ConclusiveChecks,'[]'),'Array(String)')) AS Checks
                FROM (
                    SELECT *,count() OVER (PARTITION BY JudgedRead) AS Ranges,dense_rank() OVER (PARTITION BY JudgedRead ORDER BY $SHOWN_FIRST) AS Turn
                    FROM ($ANALYSES)
                ) WHERE Ranges>1
            ) GROUP BY JudgedRead
        ) ARRAY JOIN Analyses AS Analysis
    ) AS A ON F.RangeId=A.RangeId
) WHERE IsJudgedBefore OR Place>1
