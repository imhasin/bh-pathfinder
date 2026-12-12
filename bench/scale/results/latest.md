Corpus `scale-v1`, seeds [7, 11, 23], Python 3.13.18, 4 CPUs.

**Overall (all scored rules, all runs): precision 1.0, recall 1.0, F1 1.0; 0/2208 decoys flagged.**

| Users | Nodes | Edges | JSON MB | Ingest s | Audit s | Quick wins s | Path s | Peak RSS MB | Path hops (BFS) |
|---|---|---|---|---|---|---|---|---|---|
| 1,000 | 1,337 | 3,674 | 1.1 | 0.04 | 0.02 | 0.01 | 0.008 | 40 | 5 (5) |
| 5,000 | 6,377 | 17,858 | 5.3 | 0.23 | 0.15 | 0.05 | 0.113 | 66 | 5 (5) |
| 20,000 | 25,449 | 71,709 | 21.4 | 1.31 | 1.18 | 0.19 | 0.522 | 166 | 5 (5) |
| 50,000 | 63,595 | 178,706 | 53.5 | 3.48 | 2.11 | 0.52 | 1.839 | 361 | 5 (5) |

| Rule | Precision | Recall | F1 | TP | FP | FN | Decoys flagged |
|---|---|---|---|---|---|---|---|
| ACC-ASREP | 1.0 | 1.0 | 1.0 | 234 | 0 | 0 | 0/234 |
| ACC-ASREP-PRIV | 1.0 | 1.0 | 1.0 | 234 | 0 | 0 | 0/0 |
| ACC-DESC-CREDS | 1.0 | 1.0 | 1.0 | 234 | 0 | 0 | 0/318 |
| ACC-DORMANT | 1.0 | 1.0 | 1.0 | 234 | 0 | 0 | 0/234 |
| ACC-KERBEROAST | 1.0 | 1.0 | 1.0 | 234 | 0 | 0 | 0/234 |
| ACC-KERBEROAST-PRIV | 1.0 | 1.0 | 1.0 | 234 | 0 | 0 | 0/0 |
| ACC-PWD-NOT-REQUIRED | 1.0 | 1.0 | 1.0 | 234 | 0 | 0 | 0/234 |
| ACC-SIDHISTORY-DANGEROUS | 1.0 | 1.0 | 1.0 | 234 | 0 | 0 | 0/0 |
| ACL-CONTROL-TIER0 | 1.0 | 1.0 | 1.0 | 72 | 0 | 0 | 0/72 |
| ACL-DCSYNC-NON-TIER0 | 1.0 | 1.0 | 1.0 | 72 | 0 | 0 | 0/72 |
| COMP-NO-LAPS | 1.0 | 1.0 | 1.0 | 234 | 0 | 0 | 0/288 |
| COMP-STALE | 1.0 | 1.0 | 1.0 | 234 | 0 | 0 | 0/468 |
| DEL-UNCONSTRAINED-COMPUTER | 1.0 | 1.0 | 1.0 | 234 | 0 | 0 | 0/54 |
| SESS-TIER0-ON-MEMBER | 1.0 | 1.0 | 1.0 | 246 | 0 | 0 | 0/0 |
