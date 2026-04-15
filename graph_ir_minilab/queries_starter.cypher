// =======================
// Graph IR Mini-Lab: Starter Queries (Cypher)
// =======================

// (S1) Top alerts in the incident window
MATCH (a:Alert)-[:TRIGGERED_ON]->(h:Host)
RETURN a.ts AS ts, a.severity AS sev, a.rule AS rule, h.name AS host
ORDER BY ts;

// (S2) Who received phishing-like email?
MATCH (u:User)-[r:RECEIVED]->(e:Email)
RETURN e.ts AS ts, u.name AS user, e.subject AS subject
ORDER BY ts;

// (S3) Timeline for a given user (edit user_id)
:param uid => "u_alex";
MATCH (u:User {user_id:$uid})-[l:LOGGED_IN]->(h:Host)
RETURN l.ts AS ts, u.name AS user, h.name AS host, l.method AS method
ORDER BY ts;

// (S4) Suspicious process runs (PowerShell + downloads)
MATCH (h:Host)-[:RAN]->(pr:ProcRun)-[:OF_PROCESS]->(p:Process)
WHERE toLower(p.name) CONTAINS "powershell" OR toLower(pr.cmdline) CONTAINS "downloadstring"
RETURN pr.ts AS ts, h.name AS host, p.name AS proc, pr.cmdline AS cmd
ORDER BY ts;

// (S5) Sensitive file access
MATCH (p:Process)-[:EMITTED]->(fe:FileEvent)-[:ACCESSED]->(f:File)
WHERE f.sensitivity IN ["high","medium"]
RETURN fe.ts AS ts, p.name AS proc, fe.op AS op, f.file_path AS file, f.sensitivity AS sens
ORDER BY ts;

// Template (T1): Find possible patient zero (email -> suspicious auth -> powershell)
MATCH (u:User)-[:RECEIVED]->(e:Email),
      (ae:AuthEvent)-[:INVOLVED_USER]->(u),
      (h:Host)<-[:FROM_HOST]-(ae),
      (h)-[:RAN]->(:ProcRun)-[:OF_PROCESS]->(p:Process)
WHERE ae.ts > e.ts AND (toLower(p.name) CONTAINS "powershell")
RETURN u.name AS user, min(e.ts) AS first_email, min(ae.ts) AS first_auth, count(*) AS signals
ORDER BY signals DESC;

// Template (T2): Shortest path for lateral movement between two hosts (edit names)
MATCH (a:Host {name:"WKS-FIN-01"}), (b:Host {name:"FILE-SRV-01"})
MATCH p = shortestPath( (a)-[*..6]-(b) )
RETURN p;
