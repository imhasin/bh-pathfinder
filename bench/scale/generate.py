#!/usr/bin/env python3
"""
Seeded synthetic BloodHound CE dataset at any size, with planted misconfigurations
and near-miss decoys, plus the ground truth to score them against.

    python bench/scale/generate.py --users 5000 --seed 7 --out /tmp/bhscale-5k

Writes <out>/{users,groups,computers,domains,ous,gpos,containers}.json (the same
shape SharpHound CE / bloodhound-python / nxc produce) and <out>/truth.json:

    {"rules": {"ACC-KERBEROAST": ["S-1-5-21-...-2001", ...], ...},
     "decoys": {"ACC-KERBEROAST": [...]}, "owned": "...", "da_group": "...",
     "path_hops": 5, "counts": {...}}

Every planted object is one an auditor would flag. Every decoy is a near miss that
looks similar but must NOT be flagged for that rule (disabled account, DC instead of
member server, GetChanges without GetChangesAll, "Password is managed by LAPS", ...).
Filler (the bulk of the graph) is benign for every scored rule: enabled, recent
logon, LAPS on, no SPN, no delegation, plain descriptions.
"""

from __future__ import annotations

import argparse
import json
import random
import time
from pathlib import Path

DOMAIN = "CORP.LOCAL"
DSID = "S-1-5-21-1111111111-2222222222-3333333333"
DAY = 86400

# Scored rules. Positives scale with the graph so recall is measured on more than a handful.
SCORED_RULES = (
    "ACC-KERBEROAST", "ACC-KERBEROAST-PRIV", "ACC-ASREP", "ACC-ASREP-PRIV", "ACC-PWD-NOT-REQUIRED",
    "ACC-DESC-CREDS", "ACC-DORMANT", "ACC-SIDHISTORY-DANGEROUS", "DEL-UNCONSTRAINED-COMPUTER",
    "COMP-NO-LAPS", "COMP-STALE", "ACL-DCSYNC-NON-TIER0", "ACL-CONTROL-TIER0", "SESS-TIER0-ON-MEMBER",
)

CRED_DESCRIPTIONS = ("temp password: Winter2024!", "pwd=Sup3rS3cret", "Password is P@ssw0rd1",
                     "creds: Backup#2023 for the NAS", "pw: Welcome1", "Initial pwd: Changeme123")
BENIGN_CRED_WORDING = ("Password is managed by LAPS", "Password never expires per policy", "Password: see the vault",
                       "pwd is rotated monthly", "Reset password via SSPR portal", "Credentials: ask IT",
                       "Password: N/A", "pw: 14 chars min")
FILLER_DESCRIPTIONS = ("", "Finance analyst", "Sales - EMEA", "Contractor", "Helpdesk tier 1", "Marketing")


def sid(rid) -> str:
    return f"{DSID}-{rid}"


class Builder:
    def __init__(self, n_users: int, seed: int, now: float):
        self.rng = random.Random(seed)
        self.now = now
        self.n_users = n_users
        self.n_computers = max(20, n_users // 5)
        self.n_groups = max(10, n_users // 20)
        self.users: dict[str, dict] = {}
        self.computers: dict[str, dict] = {}
        self.groups: dict[str, dict] = {}
        self.truth: dict[str, set] = {r: set() for r in SCORED_RULES}
        self.decoys: dict[str, set] = {r: set() for r in SCORED_RULES}
        self.next_rid = 2000
        self.domain_aces: list[dict] = []

    # ---------------------------------------------------------------- objects
    def rid(self) -> str:
        self.next_rid += 1
        return sid(self.next_rid)

    def user(self, name: str, oid: str | None = None, **props) -> str:
        oid = oid or self.rid()
        base = {"name": f"{name}@{DOMAIN}", "domain": DOMAIN, "enabled": True, "hasspn": False,
                "dontreqpreauth": False, "passwordnotreqd": False, "pwdneverexpires": False,
                "admincount": False, "sensitive": False, "description": self.rng.choice(FILLER_DESCRIPTIONS),
                "pwdlastset": self.now - self.rng.randint(1, 200) * DAY,
                "lastlogontimestamp": self.now - self.rng.randint(0, 30) * DAY, "sidhistory": []}
        base.update(props)
        self.users[oid] = {"ObjectIdentifier": oid, "Properties": base, "PrimaryGroupSID": sid(513),
                           "Aces": [], "AllowedToDelegate": [], "SPNTargets": [], "HasSIDHistory": []}
        self.member(oid, sid(513), "User")
        return oid

    def computer(self, name: str, oid: str | None = None, **props) -> str:
        oid = oid or self.rid()
        base = {"name": f"{name}.{DOMAIN}", "domain": DOMAIN, "enabled": True, "haslaps": True,
                "unconstraineddelegation": False, "operatingsystem": "Windows Server 2022 Standard",
                "lastlogontimestamp": self.now - self.rng.randint(0, 20) * DAY,
                "pwdlastset": self.now - self.rng.randint(0, 25) * DAY}
        base.update(props)
        self.computers[oid] = {"ObjectIdentifier": oid, "Properties": base, "PrimaryGroupSID": sid(515),
                               "Aces": [], "AllowedToDelegate": [], "AllowedToAct": [],
                               "LocalAdmins": {"Collected": True, "Results": []},
                               "Sessions": {"Collected": True, "Results": []},
                               "PrivilegedSessions": {"Collected": True, "Results": []},
                               "RegistrySessions": {"Collected": True, "Results": []},
                               "RemoteDesktopUsers": {"Collected": True, "Results": []},
                               "DcomUsers": {"Collected": True, "Results": []},
                               "PSRemoteUsers": {"Collected": True, "Results": []}}
        return oid

    def group(self, name: str, oid: str | None = None, **props) -> str:
        oid = oid or self.rid()
        base = {"name": f"{name}@{DOMAIN}", "domain": DOMAIN, "admincount": False}
        base.update(props)
        self.groups[oid] = {"ObjectIdentifier": oid, "Properties": base, "Members": [], "Aces": []}
        return oid

    def member(self, oid: str, gid: str, otype: str) -> None:
        if gid in self.groups:
            self.groups[gid]["Members"].append({"ObjectIdentifier": oid, "ObjectType": otype})
        else:  # group created later; queue it
            self._pending.append((oid, gid, otype))

    _pending: list = []

    def ace(self, target: dict, principal: str, ptype: str, right: str) -> None:
        target["Aces"].append({"PrincipalSID": principal, "PrincipalType": ptype, "RightName": right,
                               "IsInherited": False})

    def session(self, computer: str, user: str) -> None:
        self.computers[computer]["Sessions"]["Results"].append({"ComputerSID": computer, "UserSID": user})

    def local_admin(self, computer: str, principal: str, ptype: str) -> None:
        self.computers[computer]["LocalAdmins"]["Results"].append({"ObjectIdentifier": principal, "ObjectType": ptype})

    # ---------------------------------------------------------------- scenario
    def build(self) -> dict:
        rng, now = self.rng, self.now
        Builder._pending = []
        # well-known groups first so membership lands
        self.group("DOMAIN USERS", sid(513))
        self.group("DOMAIN COMPUTERS", sid(515))
        da = self.group("DOMAIN ADMINS", sid(512), admincount=True, highvalue=True)
        self.group("DOMAIN CONTROLLERS", sid(516), highvalue=True)
        self.group("ENTERPRISE ADMINS", sid(519), admincount=True, highvalue=True)
        self.group("PROTECTED USERS", sid(525))
        for oid, gid, otype in Builder._pending:
            self.groups[gid]["Members"].append({"ObjectIdentifier": oid, "ObjectType": otype})
        Builder._pending = []

        self.user("KRBTGT", sid(502), enabled=False, hasspn=True, pwdlastset=now - 30 * DAY)
        self.user("ADMINISTRATOR", sid(500), admincount=True, sensitive=True)
        self.member(sid(500), da, "User")

        dcs = []
        for i in range(max(2, self.n_users // 5000)):
            dc = self.computer(f"DC{i + 1:02d}", unconstraineddelegation=True, haslaps=False,
                               operatingsystem="Windows Server 2022 Datacenter")
            self.member(dc, sid(516), "Computer")
            self.computers[dc]["PrimaryGroupSID"] = sid(516)
            dcs.append(dc)
        self.decoys["DEL-UNCONSTRAINED-COMPUTER"].update(dcs)  # DCs are unconstrained by design
        self.decoys["COMP-NO-LAPS"].update(dcs)  # DCs have no LAPS by design

        # ---- filler
        groups = [self.group(f"G-{i:05d}") for i in range(self.n_groups)]
        computers = [self.computer(f"WS{i:06d}") for i in range(self.n_computers)]
        users = [self.user(f"U{i:06d}") for i in range(self.n_users)]
        for u in users:
            for g in rng.sample(groups, k=min(len(groups), rng.randint(1, 3))):
                self.member(u, g, "User")
        for g in groups[1:]:
            if rng.random() < 0.3:
                self.member(g, rng.choice(groups[: groups.index(g)]), "Group")  # nested, acyclic
        for c in computers:
            for u in rng.sample(users, k=min(len(users), rng.randint(0, 3))):
                self.session(c, u)
            if rng.random() < 0.2:
                self.local_admin(c, rng.choice(groups), "Group")

        k = max(3, self.n_users // 1000)  # positives per rule

        def plant(rule, oid):
            self.truth[rule].add(oid)
            return oid

        def decoy(rule, oid):
            self.decoys[rule].add(oid)
            return oid

        admins = []
        for i in range(k):
            a = self.user(f"ADM{i:03d}", admincount=True, sensitive=True)
            self.member(a, da, "User")
            admins.append(a)

        for i in range(k):
            plant("ACC-KERBEROAST", self.user(f"SVC{i:04d}", hasspn=True,
                                              serviceprincipalnames=[f"MSSQLSvc/sql{i}.{DOMAIN.lower()}:1433"]))
            p = plant("ACC-KERBEROAST-PRIV", self.user(f"SVCADM{i:03d}", hasspn=True, admincount=True, sensitive=True))
            self.member(p, da, "User")
            decoy("ACC-KERBEROAST", self.user(f"SVCOLD{i:03d}", hasspn=True, enabled=False))
            plant("ACC-ASREP", self.user(f"NOPRE{i:03d}", dontreqpreauth=True))
            p = plant("ACC-ASREP-PRIV", self.user(f"NOPREADM{i:03d}", dontreqpreauth=True, admincount=True, sensitive=True))
            self.member(p, da, "User")
            decoy("ACC-ASREP", self.user(f"NOPREOLD{i:03d}", dontreqpreauth=True, enabled=False))
            plant("ACC-PWD-NOT-REQUIRED", self.user(f"NOPWD{i:03d}", passwordnotreqd=True))
            decoy("ACC-PWD-NOT-REQUIRED", self.user(f"NOPWDOFF{i:03d}", passwordnotreqd=True, enabled=False))
            plant("ACC-DESC-CREDS", self.user(f"DESC{i:03d}", description=CRED_DESCRIPTIONS[i % len(CRED_DESCRIPTIONS)]))
            for j, text in enumerate(BENIGN_CRED_WORDING):
                if i == 0 or j == i % len(BENIGN_CRED_WORDING):
                    decoy("ACC-DESC-CREDS", self.user(f"DESCOK{i:03d}{j}", description=text))
            plant("ACC-DORMANT", self.user(f"GONE{i:03d}", lastlogontimestamp=now - rng.randint(120, 900) * DAY))
            decoy("ACC-DORMANT", self.user(f"QUIET{i:03d}", lastlogontimestamp=now - 60 * DAY))
            plant("ACC-SIDHISTORY-DANGEROUS", self.user(f"MIGR{i:03d}", sidhistory=[sid(512)]))

            c = plant("DEL-UNCONSTRAINED-COMPUTER", self.computer(f"APP{i:03d}", unconstraineddelegation=True))
            decoy("COMP-NO-LAPS", c)
            plant("COMP-NO-LAPS", self.computer(f"NOLAPS{i:03d}", haslaps=False))
            plant("COMP-STALE", self.computer(f"OLDPC{i:03d}", lastlogontimestamp=now - rng.randint(120, 900) * DAY))
            decoy("COMP-STALE", self.computer(f"IDLEPC{i:03d}", lastlogontimestamp=now - 60 * DAY))
            decoy("COMP-STALE", self.computer(f"OFFPC{i:03d}", enabled=False, lastlogontimestamp=now - 400 * DAY))

            ws = self.computer(f"ADMWS{i:03d}")
            self.session(ws, admins[i])
            plant("SESS-TIER0-ON-MEMBER", admins[i])
            self.session(dcs[i % len(dcs)], admins[(i + 1) % k])  # admin on a DC: expected

        # ACLs. DCSync needs both rights on the domain head.
        for i in range(max(1, k // 3)):
            g = plant("ACL-DCSYNC-NON-TIER0", self.group(f"SYNC-{i:02d}"))
            self.domain_aces += [{"PrincipalSID": g, "PrincipalType": "Group", "RightName": "GetChanges", "IsInherited": False},
                                 {"PrincipalSID": g, "PrincipalType": "Group", "RightName": "GetChangesAll", "IsInherited": False}]
            half = decoy("ACL-DCSYNC-NON-TIER0", self.group(f"HALFSYNC-{i:02d}"))
            self.domain_aces.append({"PrincipalSID": half, "PrincipalType": "Group", "RightName": "GetChanges",
                                     "IsInherited": False})
            u = plant("ACL-CONTROL-TIER0", self.user(f"DELEG{i:03d}"))
            self.ace(self.groups[da], u, "User", "GenericAll")
            ok = decoy("ACL-CONTROL-TIER0", self.user(f"OPS{i:03d}"))
            self.ace(self.groups[groups[i % len(groups)]], ok, "User", "GenericAll")  # non-tier0 target

        # ---- the owned -> DA chain (5 hops), as in the original bench
        jdoe = self.user("JDOE")
        helpdesk = self.group("HELPDESK")
        itsup = self.group("IT SUPPORT")
        ws02 = self.computer("WS-PATH")
        alice = self.user("ADMIN_ALICE", admincount=True, sensitive=True)
        self.member(jdoe, helpdesk, "User")
        self.ace(self.groups[itsup], helpdesk, "Group", "GenericAll")
        self.local_admin(ws02, itsup, "Group")
        self.session(ws02, alice)
        self.member(alice, da, "User")
        self.truth["SESS-TIER0-ON-MEMBER"].add(alice)

        return self._emit(jdoe, da)

    def _emit(self, owned: str, da: str) -> dict:
        domain = {"ObjectIdentifier": DSID,
                  "Properties": {"name": DOMAIN, "domain": DOMAIN, "highvalue": True, "functionallevel": "2016",
                                 "machineaccountquota": 0, "minpwdlength": 14, "pwdproperties": 1,
                                 "lockoutthreshold": 5},
                  "Aces": self.domain_aces, "Trusts": [], "Links": [], "ChildObjects": []}
        return {
            "users": list(self.users.values()), "computers": list(self.computers.values()),
            "groups": list(self.groups.values()), "domains": [domain], "ous": [], "gpos": [], "containers": [],
            "_truth": {"rules": {r: sorted(v) for r, v in self.truth.items()},
                       "decoys": {r: sorted(v - self.truth[r]) for r, v in self.decoys.items()},
                       "owned": owned, "da_group": da, "path_hops": 5,
                       "counts": {"users": len(self.users), "computers": len(self.computers),
                                  "groups": len(self.groups)}},
        }


def write(out: Path, data: dict, now: float, seed: int) -> None:
    out.mkdir(parents=True, exist_ok=True)
    for kind in ("users", "computers", "groups", "domains", "ous", "gpos", "containers"):
        payload = {"data": data[kind], "meta": {"type": kind, "count": len(data[kind]), "version": 6,
                                               "methods": 0}}
        (out / f"{kind}.json").write_text(json.dumps(payload), encoding="utf-8")
    truth = dict(data["_truth"], seed=seed, generated_for_now=now, corpus_version="scale-v1")
    (out / "truth.json").write_text(json.dumps(truth, indent=1, sort_keys=True) + "\n", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate a seeded synthetic BloodHound CE dataset with ground truth")
    ap.add_argument("--users", type=int, default=1000)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--now", type=float, default=None, help="epoch to age timestamps from (default: now)")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    if not 10 <= a.users <= 1_000_000:
        ap.error("--users must be between 10 and 1,000,000")
    now = a.now if a.now is not None else time.time()
    write(Path(a.out), Builder(a.users, a.seed, now).build(), now, a.seed)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
