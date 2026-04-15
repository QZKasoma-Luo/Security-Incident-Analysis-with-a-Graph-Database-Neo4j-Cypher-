// =======================
// Graph IR Mini-Lab Import
// Neo4j 5.x (Cypher)
// Place CSVs into Neo4j import/ directory (or mount as /var/lib/neo4j/import/data)
// Then run this whole file in Neo4j Browser.
// =======================

/* --- Constraints (safe to re-run) --- */
CREATE CONSTRAINT user_id IF NOT EXISTS FOR (u:User) REQUIRE u.user_id IS UNIQUE;
CREATE CONSTRAINT host_id IF NOT EXISTS FOR (h:Host) REQUIRE h.host_id IS UNIQUE;
CREATE CONSTRAINT ip_addr IF NOT EXISTS FOR (i:IP) REQUIRE i.ip IS UNIQUE;
CREATE CONSTRAINT file_path IF NOT EXISTS FOR (f:File) REQUIRE f.file_path IS UNIQUE;
CREATE CONSTRAINT proc_id IF NOT EXISTS FOR (p:Process) REQUIRE p.proc_id IS UNIQUE;
CREATE CONSTRAINT email_id IF NOT EXISTS FOR (e:Email) REQUIRE e.email_id IS UNIQUE;
CREATE CONSTRAINT url_id IF NOT EXISTS FOR (u:URL) REQUIRE u.url IS UNIQUE;
CREATE CONSTRAINT alert_id IF NOT EXISTS FOR (a:Alert) REQUIRE a.alert_id IS UNIQUE;
CREATE CONSTRAINT auth_id IF NOT EXISTS FOR (ae:AuthEvent) REQUIRE ae.auth_id IS UNIQUE;
CREATE CONSTRAINT flow_id IF NOT EXISTS FOR (nf:Netflow) REQUIRE nf.flow_id IS UNIQUE;
CREATE CONSTRAINT run_id IF NOT EXISTS FOR (pr:ProcRun) REQUIRE pr.run_id IS UNIQUE;
CREATE CONSTRAINT fe_id IF NOT EXISTS FOR (fe:FileEvent) REQUIRE fe.fe_id IS UNIQUE;

/* --- Nodes --- */
LOAD CSV WITH HEADERS FROM "file:///data/users.csv" AS row
MERGE (u:User {user_id: row.user_id})
SET u.name=row.name, u.dept=row.dept, u.role=row.role;

LOAD CSV WITH HEADERS FROM "file:///data/hosts.csv" AS row
MERGE (h:Host {host_id: row.host_id})
SET h.name=row.name, h.os=row.os, h.subnet=row.subnet;

LOAD CSV WITH HEADERS FROM "file:///data/ips.csv" AS row
MERGE (i:IP {ip: row.ip});

LOAD CSV WITH HEADERS FROM "file:///data/files.csv" AS row
MERGE (f:File {file_path: row.file_path})
SET f.sensitivity=row.sensitivity;

LOAD CSV WITH HEADERS FROM "file:///data/processes.csv" AS row
MERGE (p:Process {proc_id: row.proc_id})
SET p.name=row.name, p.hash=row.hash;

LOAD CSV WITH HEADERS FROM "file:///data/emails.csv" AS row
MERGE (e:Email {email_id: row.email_id})
SET e.subject=row.subject, e.ts=datetime(row.ts);

LOAD CSV WITH HEADERS FROM "file:///data/urls.csv" AS row
MERGE (u:URL {url: row.url});

LOAD CSV WITH HEADERS FROM "file:///data/alerts.csv" AS row
MERGE (a:Alert {alert_id: row.alert_id})
SET a.ts=datetime(row.ts), a.severity=row.severity, a.rule=row.rule;

LOAD CSV WITH HEADERS FROM "file:///data/auth_events.csv" AS row
MERGE (ae:AuthEvent {auth_id: row.auth_id})
SET ae.ts=datetime(row.ts), ae.type=row.type, ae.result=row.result;

LOAD CSV WITH HEADERS FROM "file:///data/netflows.csv" AS row
MERGE (nf:Netflow {flow_id: row.flow_id})
SET nf.ts=datetime(row.ts), nf.proto=row.proto, nf.port=toInteger(row.port);

LOAD CSV WITH HEADERS FROM "file:///data/proc_runs.csv" AS row
MERGE (pr:ProcRun {run_id: row.run_id})
SET pr.ts=datetime(row.ts), pr.cmdline=row.cmdline;

LOAD CSV WITH HEADERS FROM "file:///data/file_events.csv" AS row
MERGE (fe:FileEvent {fe_id: row.fe_id})
SET fe.ts=datetime(row.ts), fe.op=row.op;

/* --- Relationships --- */
LOAD CSV WITH HEADERS FROM "file:///data/rel_email_received.csv" AS row
MATCH (u:User {user_id: row.user_id}), (e:Email {email_id: row.email_id})
MERGE (u)-[r:RECEIVED]->(e)
SET r.ts=datetime(row.ts);

LOAD CSV WITH HEADERS FROM "file:///data/rel_email_url.csv" AS row
MATCH (e:Email {email_id: row.email_id}), (u:URL {url: row.url})
MERGE (e)-[:CONTAINED_URL]->(u);

LOAD CSV WITH HEADERS FROM "file:///data/rel_user_login.csv" AS row
MATCH (u:User {user_id: row.user_id}), (h:Host {host_id: row.host_id})
MERGE (u)-[r:LOGGED_IN]->(h)
SET r.ts=datetime(row.ts), r.method=row.method;

LOAD CSV WITH HEADERS FROM "file:///data/rel_auth_involved.csv" AS row
MATCH (ae:AuthEvent {auth_id: row.auth_id}), (u:User {user_id: row.user_id})
MERGE (ae)-[:INVOLVED_USER]->(u);

LOAD CSV WITH HEADERS FROM "file:///data/rel_auth_from.csv" AS row
MATCH (ae:AuthEvent {auth_id: row.auth_id}), (h:Host {host_id: row.host_id})
MERGE (ae)-[:FROM_HOST]->(h);

LOAD CSV WITH HEADERS FROM "file:///data/rel_host_flow.csv" AS row
MATCH (h:Host {host_id: row.host_id}), (nf:Netflow {flow_id: row.flow_id}), (ip:IP {ip: row.ip})
MERGE (h)-[:GENERATED]->(nf)
MERGE (nf)-[r:CONNECTED_TO]->(ip);

LOAD CSV WITH HEADERS FROM "file:///data/rel_host_ran.csv" AS row
MATCH (h:Host {host_id: row.host_id}), (pr:ProcRun {run_id: row.run_id}), (p:Process {proc_id: row.proc_id})
MERGE (h)-[:RAN]->(pr)
MERGE (pr)-[:OF_PROCESS]->(p);

LOAD CSV WITH HEADERS FROM "file:///data/rel_proc_file.csv" AS row
MATCH (p:Process {proc_id: row.proc_id}), (fe:FileEvent {fe_id: row.fe_id}), (f:File {file_path: row.file_path})
MERGE (p)-[:EMITTED]->(fe)
MERGE (fe)-[r:ACCESSED]->(f);

LOAD CSV WITH HEADERS FROM "file:///data/rel_alert_on.csv" AS row
MATCH (a:Alert {alert_id: row.alert_id}), (h:Host {host_id: row.host_id})
MERGE (a)-[:TRIGGERED_ON]->(h);

/* --- Helpful indexes for analysis speed (optional) --- */
CREATE INDEX host_name IF NOT EXISTS FOR (h:Host) ON (h.name);
CREATE INDEX user_name IF NOT EXISTS FOR (u:User) ON (u.name);

/* --- Quick verification --- */
MATCH (n) RETURN labels(n) AS label, count(*) AS cnt ORDER BY cnt DESC;
