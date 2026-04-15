# Graph IR Mini‑Lab (≤ 6 hours)

This bundle contains a complete mini‑lab on security incident analysis using a graph database.

## Contents
- `lab_sheet.tex` — student-facing lab handout (LaTeX)
- `rubric_one_page.tex` — one-page rubric (LaTeX)
- `import.cypher` — Neo4j import script
- `queries_starter.cypher` — warm-up queries + templates
- `TA_solution_key.md` — solution narrative + reference queries
- `data/` — CSVs (nodes + relationships)

## Quick start (Neo4j Desktop)
1. Create a Neo4j 5.x DB and start it.
2. Copy the folder `data/` into the DB's `import/` directory.
3. Open Neo4j Browser and run `import.cypher`.
4. Run:
   `MATCH (n) RETURN labels(n) AS label, count(*) AS cnt ORDER BY cnt DESC;`

## Notes
- Timestamps are within a ~45 minute incident window on 2026-02-12.
- The dataset is small by design, focusing on graph reasoning not volume.
