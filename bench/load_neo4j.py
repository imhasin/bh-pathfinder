#!/usr/bin/env python3
"""Load a realistic synthetic AD graph into neo4j in the BloodHound schema that
bh-pathfinder (--neo4j), GoodHound and PlumHound all read, with planted ground truth.

  NEO4J_PASSWORD=... python3 bench/load_neo4j.py bolt://127.0.0.1:7687 neo4j --wipe

WARNING: this ERASES every node in the target database before loading. Point it at a
throwaway neo4j, never at a BloodHound DB holding real collection data. --wipe is required.
The password comes from NEO4J_PASSWORD or an interactive prompt (not argv: argv is visible
to other local users via ps and lands in shell history).

Ground truth planted (bench/ground_truth.json):
  - 1 owned foothold with a 5-hop path to Domain Admins (MemberOf/GenericAll/AdminTo/HasSession)
  - N kerberoastable users (hasspn + admincount)   - N AS-REP roastable (dontreqpreauth)
  - 1 non-DC with unconstrained delegation          - IT group with DCSync (GetChanges+GetChangesAll on domain)
Everything else is benign filler so detectors must separate signal from noise.
"""
import argparse, getpass, json, os, sys, random
from neo4j import GraphDatabase
random.seed(1337)
ap = argparse.ArgumentParser(description="Load the synthetic benchmark graph into a THROWAWAY neo4j.")
ap.add_argument("uri", help="bolt://127.0.0.1:7687")
ap.add_argument("user", nargs="?", default="neo4j")
ap.add_argument("--database", default="neo4j")
ap.add_argument("--wipe", action="store_true",
                help="required: confirm that every existing node in the database may be deleted")
args = ap.parse_args()
if not args.wipe:
    sys.exit("refusing to run without --wipe: this deletes ALL nodes in the target database first "
             "(use a throwaway neo4j, not one holding real BloodHound data)")
URI, USER = args.uri, args.user
PW = os.environ.get("NEO4J_PASSWORD") or getpass.getpass(f"neo4j password for {USER}: ")
DOM = "CORP.LOCAL"; DSID = "S-1-5-21-1111111111-2222222222-3333333333"
def sid(x): return f"{DSID}-{x}"
N_USERS, N_COMPUTERS, N_GROUPS = 300, 40, 25
drv = GraphDatabase.driver(URI, auth=(USER, PW))
cy = []
def node(label, oid, name, **props):
    props.update(objectid=oid, name=name, domain=DOM)
    cy.append(("node", label, dict(props)))
def edge(a, b, kind):
    cy.append(("edge", a, b, kind))

node("Domain", DSID, DOM, highvalue=True, functionallevel="2016")
# core groups
node("Group", sid(512), f"DOMAIN ADMINS@{DOM}", highvalue=True, admincount=True)
node("Group", sid(519), f"ENTERPRISE ADMINS@{DOM}", highvalue=True, admincount=True)
node("Group", sid(513), f"DOMAIN USERS@{DOM}", highvalue=False)
node("Group", sid("IT"), f"IT SUPPORT@{DOM}", highvalue=False)
node("Group", sid("HELP"), f"HELPDESK@{DOM}", highvalue=False)
# filler groups
for i in range(N_GROUPS):
    node("Group", sid(f"G{i}"), f"GROUP{i}@{DOM}", highvalue=False)
# computers
for i in range(N_COMPUTERS):
    unc = (i == 7)  # WS07: unconstrained delegation, not a DC
    node("Computer", sid(f"C{i}"), f"WS{i:02d}.{DOM}", unconstraineddelegation=unc,
         operatingsystem="Windows 10", enabled=True)
node("Computer", sid("DC"), f"DC01.{DOM}", unconstraineddelegation=True, operatingsystem="Windows Server 2019", enabled=True)
# users
for i in range(N_USERS):
    node("User", sid(f"U{i}"), f"USER{i}@{DOM}", enabled=True, admincount=False, hasspn=False, dontreqpreauth=False)
# planted principals
node("User", sid("JDOE"), f"JDOE@{DOM}", enabled=True)            # owned foothold
node("User", sid("ALICE"), f"ALICE@{DOM}", enabled=True, admincount=True)  # DA
# kerberoastable (hasspn + admincount)
roast = [f"SVC_SQL@{DOM}", f"SVC_WEB@{DOM}", f"SVC_BACKUP@{DOM}"]
for i, nm in enumerate(roast):
    node("User", sid(f"SPN{i}"), nm, enabled=True, hasspn=True, admincount=True, serviceprincipalnames=["MSSQL/host"])
# AS-REP roastable (dontreqpreauth)
asrep = [f"LEGACY1@{DOM}", f"LEGACY2@{DOM}"]
for i, nm in enumerate(asrep):
    node("User", sid(f"ASR{i}"), nm, enabled=True, dontreqpreauth=True)

# --- the planted 5-hop path: JDOE -MemberOf-> HELPDESK -GenericAll-> IT SUPPORT -AdminTo-> WS01 -HasSession-> ALICE -MemberOf-> DA
edge(sid("JDOE"), sid("HELP"), "MemberOf")
edge(sid("HELP"), sid("IT"), "GenericAll")
edge(sid("IT"), sid("C1"), "AdminTo")
edge(sid("C1"), sid("ALICE"), "HasSession")
edge(sid("ALICE"), sid(512), "MemberOf")
# DCSync: IT SUPPORT has GetChanges + GetChangesAll on the domain
edge(sid("IT"), DSID, "GetChanges"); edge(sid("IT"), DSID, "GetChangesAll")
# everyone is a domain user; add benign memberships + a few admin edges as noise
allusers = [sid(f"U{i}") for i in range(N_USERS)] + [sid("JDOE")] + [sid(f"SPN{i}") for i in range(3)] + [sid(f"ASR{i}") for i in range(2)]
for u in allusers: edge(u, sid(513), "MemberOf")
for i in range(N_USERS):
    if random.random() < 0.3: edge(sid(f"U{i}"), sid(f"G{random.randrange(N_GROUPS)}"), "MemberOf")
    if random.random() < 0.1: edge(sid(f"U{i}"), sid(f"C{random.randrange(N_COMPUTERS)}"), "AdminTo")
    if random.random() < 0.15: edge(sid(f"C{random.randrange(N_COMPUTERS)}"), sid(f"U{i}"), "HasSession")

with drv, drv.session(database=args.database) as s:
    s.run("MATCH (n) DETACH DELETE n")
    for item in cy:
        if item[0] == "node":
            _, label, props = item
            keys = ", ".join(f"{k}: ${k}" for k in props)
            s.run(f"CREATE (n:Base:{label} {{{keys}}})", **props)
    s.run("MATCH (n) WHERE n.objectid IS NOT NULL RETURN count(n)")
    for item in cy:
        if item[0] == "edge":
            _, a, b, kind = item
            s.run(f"MATCH (a {{objectid:$a}}),(b {{objectid:$b}}) CREATE (a)-[:{kind}]->(b)", a=a, b=b)
    n = s.run("MATCH (n) RETURN count(n) AS c").single()["c"]
    e = s.run("MATCH ()-[r]->() RETURN count(r) AS c").single()["c"]
print(f"loaded {n} nodes, {e} edges")
gt = {"domain": DOM, "owned": "JDOE@"+DOM, "da_group": f"DOMAIN ADMINS@{DOM}",
      "path_hops": 5, "kerberoastable": roast, "asrep_roastable": asrep,
      "unconstrained_deleg_non_dc": [f"WS07.{DOM}"], "dcsync_principals": [f"IT SUPPORT@{DOM}"]}
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "ground_truth.json"), "w") as f:
    json.dump(gt, f, indent=2)
print("wrote ground_truth.json")
