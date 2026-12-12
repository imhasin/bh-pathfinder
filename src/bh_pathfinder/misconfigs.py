"""
Misconfiguration audit: a defender-style checklist run over BloodHound data.

Where quickwins.py hunts for single things an operator can exploit right now,
this module reports *what is misconfigured* in the domain and how to fix it,
grouped by severity. The check list is the overlap of what PingCastle's
healthcheck rules, Tenable's AD Indicators of Exposure, the CISA/NSA
"Detecting and Mitigating AD Compromises" guide and the Microsoft Enterprise
Access Model flag - restricted to things BloodHound's collectors actually
record (object properties, group membership, ACEs, sessions, delegation,
trusts, GPO links). Checks that need data BloodHound doesn't collect are
listed in OUT_OF_SCOPE rather than guessed at.

Every check degrades quietly: if a property isn't present in the dataset
(older collector, different collector) the check is skipped and recorded in
AuditResult.skipped, so an empty section never means "clean" by accident.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

import networkx as nx

from .graphmodel import BHGraph

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}

# Thresholds (days / counts). Heuristics, tweak to taste.
KRBTGT_MAX_AGE_DAYS = 180
PRIV_PWD_MAX_AGE_DAYS = 3 * 365
DORMANT_DAYS = 90
MAX_ADMINS = 10

# Well-known group RIDs that make up Tier 0 (Microsoft Enterprise Access
# Model + AdminSDHolder-protected groups). Matched on the SID suffix because
# BloodHound ids are DOMAIN-SID-RID or DOMAIN-S-1-5-32-RID.
TIER0_GROUP_SUFFIXES = (
    "-512",  # Domain Admins
    "-518",  # Schema Admins
    "-519",  # Enterprise Admins
    "-516",  # Domain Controllers
    "-526",  # Key Admins
    "-527",  # Enterprise Key Admins
    "-S-1-5-32-544",  # Administrators
    "-S-1-5-32-548",  # Account Operators
    "-S-1-5-32-549",  # Server Operators
    "-S-1-5-32-550",  # Print Operators
    "-S-1-5-32-551",  # Backup Operators
    "-S-1-5-32-552",  # Replicators
)
TIER0_NAME_HINTS = (
    "DOMAIN ADMINS@", "ENTERPRISE ADMINS@", "SCHEMA ADMINS@", "ADMINISTRATORS@",
    "DOMAIN CONTROLLERS@", "ACCOUNT OPERATORS@", "SERVER OPERATORS@",
    "BACKUP OPERATORS@", "PRINT OPERATORS@", "KEY ADMINS@",
)
# Principals that legitimately hold control over Tier-0 objects by default.
EXPECTED_CONTROLLER_SUFFIXES = ("S-1-5-18", "S-1-5-9", "S-1-3-0", "S-1-5-10", "S-1-5-32-544")
# "Everyone-like" principals: holding a right here means holding it for all users.
BROAD_SUFFIXES = ("S-1-1-0", "S-1-5-11", "-513", "-515", "S-1-5-32-545")
BROAD_NAME_HINTS = ("EVERYONE@", "AUTHENTICATED USERS@", "DOMAIN USERS@", "DOMAIN COMPUTERS@", "USERS@")

CONTROL_RIGHTS = {
    "Owns", "GenericAll", "GenericWrite", "WriteOwner", "WriteDacl", "AllExtendedRights",
    "ForceChangePassword", "AddMember", "AddSelf", "AddKeyCredentialLink", "WriteSPN",
    "WriteAccountRestrictions", "AddAllowedToAct", "DCSync",
}
LAPS_GMSA_RIGHTS = {"ReadLAPSPassword", "SyncLAPSPassword", "ReadGMSAPassword"}

OUT_OF_SCOPE = [
    ("SMB signing / SMBv1 / NTLMv1 / LDAP signing & channel binding", "host/DC configuration, not in BloodHound data (PingCastle S-SMB-v1, S-OldNtlm; NSA/CISA)"),
    ("MS14-068 / MS17-010 / Zerologon / PrintNightmare patch level", "needs a vulnerability scan (PingCastle S-Vuln-*, Tenable Netlogon IOE)"),
    ("Spooler / coercion-capable RPC interfaces on DCs", "needs live RPC probing (PingCastle A-DC-Coerce)"),
    ("GPP cpassword, GPO contents, audit policy, Defender ASR", "needs SYSVOL file content (PingCastle S-*GPO*, A-AuditDC)"),
    ("SYSVOL / NETLOGON file permissions, logon-script ACLs", "file-system ACLs aren't collected (PingCastle P-DelegationLoginScript)"),
    ("DNS zone secure-update settings, DnsAdmins DLL abuse config", "DNS data isn't collected (PingCastle A-DnsZoneUpdate*)"),
    ("AD backup age, Recycle Bin, schema extensions, dsHeuristics", "partition/schema metadata isn't collected"),
    ("Reversible-encryption flag, DES-only flag, AES support", "raw userAccountControl/msDS-SupportedEncryptionTypes aren't exported by most collectors"),
    ("Exchange / WSUS / SCCM / Entra Connect server configuration", "application config; only the resulting ACL edges are visible"),
    ("Fine-grained password policies (PSOs) applied to users", "PSO objects aren't collected"),
    ("Kerberos armoring, AES-on-trusts, Seamless-SSO account age", "msDS-* settings not exported"),
    ("AD CS ESC8 / ESC11 (HTTP/RPC enrollment relay)", "whether web/RPC enrollment is reachable needs live probing (Certipy relay); template/CA ACL-based ESCs are assessed"),
]


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str  # critical | high | medium | low | info
    category: str
    objects: list[str]
    detail: str
    fix: str
    refs: list[str] = field(default_factory=list)
    # One dict per affected object with the columns worth exporting (always has
    # an "object" key that matches `objects`). Drives the CSV/JSON/HTML exports.
    rows: list[dict] = field(default_factory=list)


@dataclass
class AuditResult:
    domain: str
    findings: list[Finding]
    skipped: list[tuple[str, str]]  # (check, reason)
    counts: dict[str, int]  # node-type counts for the header


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

def _ci(props: dict, key: str, default=None):
    if not isinstance(props, dict):
        return default
    for k, v in props.items():
        if k.lower() == key.lower():
            return v
    return default


def _has(props: dict, key: str) -> bool:
    return isinstance(props, dict) and any(k.lower() == key.lower() for k in props)


def _truthy(val) -> bool:
    if isinstance(val, str):
        return val.strip().lower() in ("true", "1", "yes")
    return bool(val)


def _num(props: dict, key: str) -> float | None:
    v = _ci(props, key)
    try:
        v = float(v)
    except (TypeError, ValueError):
        return None
    return v if v > 0 else None


def _iso_date(ts: float | None) -> str:
    if not ts:
        return ""
    try:
        return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d")
    except (OverflowError, OSError, ValueError):
        return ""


def _age_days(ts: float | None, now: float) -> float | None:
    if ts is None:
        return None
    return (now - ts) / 86400.0


def _sid_matches(nid: str, suffixes) -> bool:
    nid = nid.upper()
    return any(nid.endswith(s) for s in suffixes)


class _Ctx:
    """Precomputed lookups shared by all checks."""

    def __init__(self, graph: BHGraph, now: float):
        self.graph = graph
        self.g = graph.g
        self.now = now
        g = self.g

        member_h = nx.DiGraph()
        member_h.add_nodes_from(g.nodes)
        member_h.add_edges_from((u, v) for u, v, k in g.edges(keys=True) if k == "MemberOf")
        self.member_h = member_h

        contains_h = nx.DiGraph()
        contains_h.add_nodes_from(g.nodes)
        contains_h.add_edges_from((u, v) for u, v, k in g.edges(keys=True) if k == "Contains")
        self.contains_h = contains_h

        self.tier0_groups: set[str] = set()
        for nid, d in g.nodes(data=True):
            if d.get("type") != "Group":
                continue
            name = (d.get("name") or "").upper()
            if _sid_matches(nid, TIER0_GROUP_SUFFIXES) or any(name.startswith(h) for h in TIER0_NAME_HINTS):
                self.tier0_groups.add(nid)

        self.tier0_members: set[str] = set(self.tier0_groups)
        for gid in self.tier0_groups:
            self.tier0_members |= nx.ancestors(member_h, gid)

        self.dc_group_ids = {n for n in self.tier0_groups
                             if _sid_matches(n, ("-516",)) or (g.nodes[n].get("name") or "").upper().startswith("DOMAIN CONTROLLERS@")}
        self.dcs: set[str] = set()
        for nid, d in g.nodes(data=True):
            if d.get("type") != "Computer":
                continue
            in_dc_group = any(nx.has_path(member_h, nid, gid) for gid in self.dc_group_ids) if self.dc_group_ids else False
            if in_dc_group or _truthy(_ci(d.get("props", {}), "isdc", False)):
                self.dcs.add(nid)

        domains = [n for n, d in g.nodes(data=True) if d.get("type") == "Domain"]
        self.domain_nodes = domains
        primary = (g.nodes[domains[0]].get("name") if domains else None) or "unknown domain"
        # A merged forest / multi-domain collection shouldn't claim to be a
        # single domain in the report header.
        self.domain_name = (f"{primary} (+{len(domains) - 1} more domain(s) in collection)"
                            if len(domains) > 1 else primary)
        self.domain_sid = graph.domain_sid

    # name/type helpers
    def name(self, nid: str) -> str:
        return self.g.nodes.get(nid, {}).get("name", nid)

    def ntype(self, nid: str) -> str:
        return self.g.nodes.get(nid, {}).get("type", "Base")

    def is_privileged(self, nid: str) -> bool:
        d = self.g.nodes.get(nid, {})
        return nid in self.tier0_members or bool(d.get("admincount"))

    def is_broad(self, nid: str) -> bool:
        name = (self.name(nid) or "").upper()
        return _sid_matches(nid, BROAD_SUFFIXES) or any(name.startswith(h) for h in BROAD_NAME_HINTS)

    def is_expected_controller(self, nid: str) -> bool:
        return _sid_matches(nid, EXPECTED_CONTROLLER_SUFFIXES) or nid in self.tier0_members

    def users(self, enabled_only: bool = True):
        for nid, d in self.g.nodes(data=True):
            if d.get("type") == "User" and (not enabled_only or d.get("enabled", True) is not False):
                yield nid, d, d.get("props", {})

    def computers(self, enabled_only: bool = True):
        for nid, d in self.g.nodes(data=True):
            if d.get("type") == "Computer" and (not enabled_only or d.get("enabled", True) is not False):
                yield nid, d, d.get("props", {})

    def descendants(self, container: str) -> set[str]:
        return nx.ancestors(self.contains_h, container)  # edges are child -> parent

    # -- export rows -------------------------------------------------------
    # Columns deliberately exclude free-text attributes (e.g. description):
    # they can hold secrets and the export files get passed around.

    def node_row(self, nid: str, obj: str | None = None, **extra) -> dict:
        d = self.g.nodes.get(nid, {})
        props = d.get("props", {}) if isinstance(d.get("props"), dict) else {}
        t = d.get("type", "Base")
        name = d.get("name", nid)
        row: dict = {"object": obj or name, "name": name, "type": t, "object_id": nid}
        if t == "User":
            spns = _ci(props, "serviceprincipalnames") or []
            if isinstance(spns, (list, tuple)):
                spns = "; ".join(str(x) for x in spns)
            row.update({
                "enabled": d.get("enabled"),
                "privileged": self.is_privileged(nid),
                "admincount": bool(d.get("admincount")),
                "password_last_set": _iso_date(_num(props, "pwdlastset")),
                "last_logon": _iso_date(_num(props, "lastlogontimestamp")),
                "password_never_expires": _truthy(_ci(props, "pwdneverexpires")),
                "spns": str(spns)[:300],
            })
        elif t == "Computer":
            row.update({
                "operating_system": _ci(props, "operatingsystem") or "",
                "enabled": d.get("enabled"),
                "domain_controller": nid in self.dcs,
                "laps": _truthy(_ci(props, "haslaps")) if _has(props, "haslaps") else "",
                "last_logon": _iso_date(_num(props, "lastlogontimestamp")),
                "password_last_set": _iso_date(_num(props, "pwdlastset")),
                "unconstrained_delegation": bool(d.get("unconstrained_delegation")
                                                 or _truthy(_ci(props, "unconstraineddelegation"))),
            })
        row.update(extra)
        return row

    def edge_row(self, u: str, v: str, right: str, tier: str = "", obj: str | None = None) -> dict:
        return {
            "object": obj or f"{self.name(u)} -[{right}]-> {self.name(v)}",
            "principal": self.name(u), "principal_type": self.ntype(u),
            "right": right,
            "target": self.name(v), "target_type": self.ntype(v),
            "target_tier": tier,
        }

    def prop_collected(self, kind: str, key: str) -> bool:
        return any(_has(d.get("props", {}), key) for _, d in self.g.nodes(data=True) if d.get("type") == kind)


# --------------------------------------------------------------------------
# the audit
# --------------------------------------------------------------------------

def run_audit(graph: BHGraph, now: float | None = None) -> AuditResult:
    ctx = _Ctx(graph, now if now is not None else time.time())
    findings: list[Finding] = []
    skipped: list[tuple[str, str]] = []

    def add(rule_id, title, severity, category, objs, detail, fix, refs=()):
        by_obj: dict[str, dict] = {}
        for o in objs:
            row = o if isinstance(o, dict) else {"object": o}
            by_obj.setdefault(row["object"], row)
        if by_obj:
            keys = sorted(by_obj)
            findings.append(Finding(rule_id, title, severity, category, keys, detail, fix, list(refs),
                                    [by_obj[k] for k in keys]))

    for fn in (_check_accounts, _check_delegation, _check_privileged_groups, _check_acls,
               _check_gpo_ou_control, _check_sessions, _check_computers, _check_domain_config,
               _check_trusts, _check_adcs):
        fn(ctx, add, skipped)

    findings.sort(key=lambda f: (SEVERITY_RANK.get(f.severity, 9), f.category, f.rule_id))
    stats = graph.stats()["by_type"]
    return AuditResult(domain=ctx.domain_name, findings=findings, skipped=skipped, counts=stats)


# --------------------------------------------------------------------------
# accounts
# --------------------------------------------------------------------------

# "password: <value>" where the value looks like a secret (has a digit or a symbol,
# 4+ chars). Plain words are skipped: "Password is managed by LAPS", "pwd is rotated
# monthly", "Password: N/A" were false positives with a bare \S+. Trade-off: an
# all-letters password ("pw: hunter") is missed. Lookahead is bounded (ReDoS-safe).
_CRED_IN_TEXT = re.compile(r"(?i)\b(pass(word|wd)?|pwd|pw|cred(s|entials)?)\b\s*(is|=|:)\s*"
                           r"(?=\S{0,64}[\d!@#$%^&*?_+~])\S{4,}")


def _check_accounts(ctx: _Ctx, add, skipped):
    now = ctx.now
    kerb_priv, kerb_other, asrep_priv, asrep_other = [], [], [], []
    pwd_nr, pwd_never_priv, pwd_never_other, pwd_old_priv = [], [], [], []
    dormant_priv, dormant_other, disabled_priv, stale_admincount = [], [], [], []
    primary_group_priv, primary_group_other = [], []
    sidhist_dangerous, sidhist_other = [], []
    desc_creds, not_sensitive_priv, not_protected_priv = [], [], []
    guest_enabled, krbtgt_old = [], []

    protected_users = [n for n, d in ctx.g.nodes(data=True)
                       if d.get("type") == "Group" and (d.get("name") or "").upper().startswith("PROTECTED USERS@")]
    protected_members = set()
    for gid in protected_users:
        protected_members |= nx.ancestors(ctx.member_h, gid)

    for nid, d, props in ctx.users(enabled_only=False):
        name = d.get("name", nid)
        enabled = d.get("enabled", True) is not False
        priv = ctx.is_privileged(nid)
        in_tier0 = nid in ctx.tier0_members

        if not enabled:
            if in_tier0:
                disabled_priv.append(ctx.node_row(nid))
            continue

        if _truthy(_ci(props, "hasspn")) or _ci(props, "serviceprincipalnames"):
            if name.upper().startswith("KRBTGT@") or nid.upper().endswith("-502"):
                pass  # krbtgt always carries an SPN
            elif _truthy(_ci(props, "gmsa")) or _truthy(_ci(props, "msa")):
                pass  # managed service account: 120+ char random password, not crackable
            else:
                (kerb_priv if priv else kerb_other).append(ctx.node_row(nid))
        if _truthy(_ci(props, "dontreqpreauth")):
            (asrep_priv if priv else asrep_other).append(ctx.node_row(nid))
        if _truthy(_ci(props, "passwordnotreqd")) and not nid.upper().endswith("-501"):
            pwd_nr.append(ctx.node_row(nid))  # the built-in Guest account carries this flag by default
        if _truthy(_ci(props, "pwdneverexpires")):
            (pwd_never_priv if priv else pwd_never_other).append(ctx.node_row(nid))

        pls = _age_days(_num(props, "pwdlastset"), now)
        if name.upper().startswith("KRBTGT@"):
            if pls is not None and pls > KRBTGT_MAX_AGE_DAYS:
                krbtgt_old.append(ctx.node_row(nid, f"{name} (password {int(pls)} days old)", password_age_days=int(pls)))
        elif priv and pls is not None and pls > PRIV_PWD_MAX_AGE_DAYS:
            pwd_old_priv.append(ctx.node_row(nid, f"{name} ({int(pls)} days)", password_age_days=int(pls)))

        ll = _age_days(_num(props, "lastlogontimestamp"), now)
        if ll is not None and ll > DORMANT_DAYS:
            (dormant_priv if priv else dormant_other).append(
                ctx.node_row(nid, f"{name} ({int(ll)}d)", days_inactive=int(ll)))

        if d.get("admincount") and nid not in ctx.tier0_members:
            stale_admincount.append(ctx.node_row(nid))

        pg = d.get("primarygroup")
        if pg and not str(pg).upper().endswith(("-513", "-514")):  # 513 Domain Users, 514 Domain Guests (Guest)
            (primary_group_priv if pg.upper() in ctx.tier0_groups else primary_group_other).append(
                ctx.node_row(nid, f"{name} (primary group {ctx.name(pg.upper())})",
                             primary_group=ctx.name(pg.upper())))

        sidh = _ci(props, "sidhistory") or []
        if isinstance(sidh, str):
            sidh = [sidh]
        elif not isinstance(sidh, list):
            sidh = []
        for s in sidh:
            s = str(s).upper()
            same_domain = ctx.domain_sid and s.startswith(ctx.domain_sid.upper() + "-")
            rid = s.rsplit("-", 1)[-1]
            if same_domain or rid in ("500", "512", "518", "519", "544") or s.endswith("-S-1-5-32-544"):
                sidhist_dangerous.append(ctx.node_row(nid, f"{name} (SIDHistory {s})", sid_history=s))
            else:
                sidhist_other.append(ctx.node_row(nid, f"{name} (SIDHistory {s})", sid_history=s))

        desc = _ci(props, "description") or ""
        if isinstance(desc, str) and _CRED_IN_TEXT.search(desc):
            desc_creds.append(ctx.node_row(nid))

        if priv:
            if _has(props, "sensitive") and not _truthy(_ci(props, "sensitive")):
                not_sensitive_priv.append(ctx.node_row(nid))
            if protected_users and nid not in protected_members and in_tier0 \
                    and not name.upper().startswith("KRBTGT@"):
                not_protected_priv.append(ctx.node_row(nid))

        if nid.upper().endswith("-501"):
            guest_enabled.append(ctx.node_row(nid))

    add("ACC-KERBEROAST-PRIV", "Privileged accounts with an SPN (Kerberoastable)", "critical", "Accounts",
        kerb_priv,
        "Any domain user can request a service ticket for these accounts and crack it offline; "
        "a cracked password here is a Tier-0 compromise.",
        "Remove the SPN or move the service to a gMSA; take the account out of privileged groups; "
        "if it must stay, 30+ random characters and AES-only Kerberos.",
        ["PingCastle P-Kerberoasting", "Tenable IOE: Privileged Accounts Running Kerberos Services",
         "CISA/NSA AD compromises: Kerberoasting"])
    add("ACC-KERBEROAST", "User accounts with an SPN (Kerberoastable)", "high", "Accounts", kerb_other,
        "Service-ticket hashes for these accounts are available to every authenticated user for offline cracking.",
        "Convert to gMSAs where possible; otherwise set 30+ character random passwords and enforce AES.",
        ["Tenable IOE: Service Accounts Misconfigurations", "CISA/NSA AD compromises: Kerberoasting"])
    add("ACC-ASREP-PRIV", "Privileged accounts without Kerberos pre-authentication", "critical", "Accounts",
        asrep_priv,
        "An AS-REP can be requested with no credentials and cracked offline.",
        "Clear 'Do not require Kerberos preauthentication' on the account.",
        ["PingCastle S-NoPreAuthAdmin", "CISA/NSA AD compromises: AS-REP roasting"])
    add("ACC-ASREP", "Accounts without Kerberos pre-authentication", "high", "Accounts", asrep_other,
        "An AS-REP can be requested with no credentials and cracked offline.",
        "Clear 'Do not require Kerberos preauthentication'; where unavoidable use 30+ character passwords.",
        ["PingCastle S-NoPreAuth", "CISA/NSA AD compromises: AS-REP roasting"])
    add("ACC-PWD-NOT-REQUIRED", "Accounts with PASSWD_NOTREQD set", "high", "Accounts", pwd_nr,
        "These accounts may have an empty password and can bypass the password policy.",
        "Clear the flag and force a password reset (Set-ADUser -PasswordNotRequired $false).",
        ["PingCastle S-PwdNotRequired", "Tenable IOE: Account with Possible Empty Password"])
    add("ACC-PWD-NEVER-EXPIRES-PRIV", "Privileged accounts whose password never expires", "medium", "Accounts",
        pwd_never_priv,
        "Admin credentials that never rotate stay valid through every historic leak and are ideal spray/reuse targets.",
        "Rotate on a schedule or move to gMSA / PAM-managed passwords; disable the flag.",
        ["PingCastle P-ServiceDomainAdmin", "Tenable IOE: Accounts With Never Expiring Passwords"])
    add("ACC-PWD-NEVER-EXPIRES", "Accounts whose password never expires", "low", "Accounts", pwd_never_other,
        "Non-rotating passwords; common for service accounts.",
        "Use gMSAs for services; otherwise rotate regularly and keep passwords long and random.",
        ["PingCastle S-PwdNeverExpires"])
    add("ACC-PRIV-PWD-OLD", f"Privileged passwords older than {PRIV_PWD_MAX_AGE_DAYS // 365} years", "high",
        "Accounts", pwd_old_priv,
        "Old admin passwords predate current policy and have had years of exposure to leaks and shoulder-surfing.",
        "Reset the passwords and enforce rotation for admin accounts.",
        ["PingCastle P-AdminPwdTooOld", "Tenable IOE: Accounts Using Old Passwords"])
    add("ACC-KRBTGT-OLD", f"KRBTGT password older than {KRBTGT_MAX_AGE_DAYS} days", "high", "Accounts", krbtgt_old,
        "A stale krbtgt key means any previously stolen key still mints valid golden tickets.",
        "Reset krbtgt twice (10+ hours apart) and repeat at least annually.",
        ["PingCastle A-Krbtgt", "Tenable IOE: Last Password Change on KRBTGT Account",
         "CISA/NSA AD compromises: Golden ticket"])
    add("ACC-SIDHISTORY-DANGEROUS", "Accounts with a privileged or same-domain SID in SIDHistory", "critical",
        "Accounts", sidhist_dangerous,
        "SIDHistory silently grants the old SID's access; a same-domain or admin SID is a classic persistence backdoor.",
        "Remove the SIDHistory values (Set-ADUser -Remove @{SIDHistory=...}) after confirming no migration dependency.",
        ["PingCastle T-SIDHistorySameDomain", "Tenable IOE: Accounts With a Dangerous SID History Attribute"])
    add("ACC-SIDHISTORY", "Accounts carrying SIDHistory", "low", "Accounts", sidhist_other,
        "Leftover migration SIDHistory widens access invisibly.",
        "Clean up after domain migrations once resources are re-ACL'd.", ["PingCastle S-SIDHistory"])
    add("ACC-DESC-CREDS", "Passwords in account descriptions", "high", "Accounts", desc_creds,
        "The description attribute is readable by every authenticated user; it looks like it contains a password.",
        "Remove the text, rotate the password, and scan descriptions regularly.",
        ["Tenable IOE: Potential Clear-Text Password"])
    add("ACC-PRIMARY-GROUP-PRIV", "Users whose primary group is a privileged group", "critical", "Accounts",
        primary_group_priv,
        "Primary-group membership doesn't show in the group's member list, so this hides privileged access.",
        "Reset the primary group to Domain Users (-513).",
        ["PingCastle S-PrimaryGroup", "Tenable IOE: User Primary Group"])
    add("ACC-PRIMARY-GROUP", "Users with a non-default primary group", "medium", "Accounts", primary_group_other,
        "Hidden group membership via primaryGroupID.", "Reset to Domain Users unless there is a documented reason.",
        ["PingCastle S-PrimaryGroup"])
    add("ACC-ADMINCOUNT-STALE", "adminCount=1 on accounts outside protected groups", "medium", "Accounts",
        stale_admincount,
        "Orphaned adminCount means AdminSDHolder protection (ACL inheritance disabled) lingers after the account "
        "left its privileged group, and it hides accounts that were once privileged.",
        "Clear adminCount and re-enable ACL inheritance on these objects.",
        ["Tenable IOE: AdminCount Attribute Set on Standard Users"])
    add("ACC-NOT-SENSITIVE", "Privileged accounts not marked 'sensitive and cannot be delegated'", "medium",
        "Accounts", not_sensitive_priv,
        "Their credentials can be forwarded through Kerberos delegation.",
        "Tick 'Account is sensitive and cannot be delegated' on every privileged account.",
        ["PingCastle P-Delegated", "CISA/NSA AD compromises: Unconstrained delegation"])
    add("ACC-NOT-PROTECTED-USERS", "Tier-0 accounts outside the Protected Users group", "medium", "Accounts",
        not_protected_priv,
        "Protected Users blocks NTLM, DES/RC4 and credential caching for the account.",
        "Add Tier-0 user accounts to Protected Users (test service accounts first).",
        ["PingCastle P-ProtectedUsers", "Tenable IOE: Protected Users Group Not Used"])
    add("ACC-DISABLED-IN-PRIV-GROUP", "Disabled accounts still in privileged groups", "low", "Accounts",
        disabled_priv, "Unused accounts that could be re-enabled with their privileges intact.",
        "Remove from privileged groups.", ["Tenable IOE: Disabled Accounts in Privileged Groups"])
    add("ACC-DORMANT-PRIV", f"Privileged accounts inactive for {DORMANT_DAYS}+ days", "medium", "Accounts",
        dormant_priv, "Unwatched admin accounts are prime takeover targets.",
        "Disable or remove accounts that are no longer used.",
        ["Tenable IOE: Dormant Accounts / Never Used Privileged User"])
    add("ACC-DORMANT", f"Enabled accounts inactive for {DORMANT_DAYS}+ days", "low", "Accounts", dormant_other,
        "Stale accounts widen the spray/takeover surface.", "Disable then delete inactive accounts.",
        ["PingCastle S-Inactive", "Tenable IOE: Dormant Accounts"])
    add("ACC-GUEST-ENABLED", "Built-in Guest account is enabled", "low", "Accounts", guest_enabled,
        "The Guest account should stay disabled.", "Disable the account.", ["Tenable IOE: Enabled Guest Account"])

    for kind, key in (("User", "pwdlastset"), ("User", "lastlogontimestamp"), ("User", "sensitive")):
        if not ctx.prop_collected(kind, key):
            skipped.append((f"user '{key}' checks", f"property '{key}' not present in this collection"))


# --------------------------------------------------------------------------
# delegation
# --------------------------------------------------------------------------

def _check_delegation(ctx: _Ctx, add, skipped):
    g = ctx.g
    unc_comp, unc_user, unc_dc = [], [], []
    s4u = []
    deleg_to_dc, rbcd_dc = [], []

    for nid, d, props in ctx.computers():
        if d.get("unconstrained_delegation") or _truthy(_ci(props, "unconstraineddelegation")):
            (unc_dc if nid in ctx.dcs else unc_comp).append(ctx.node_row(nid))
        if _truthy(_ci(props, "trustedtoauth")):
            s4u.append(ctx.node_row(nid))
    for nid, d, props in ctx.users():
        if d.get("unconstrained_delegation") or _truthy(_ci(props, "unconstraineddelegation")):
            unc_user.append(ctx.node_row(nid))
        if _truthy(_ci(props, "trustedtoauth")):
            s4u.append(ctx.node_row(nid))

    for u, v, k in g.edges(keys=True):
        if k == "AllowedToDelegate" and v in ctx.dcs and u not in ctx.dcs:
            deleg_to_dc.append(ctx.edge_row(u, v, "AllowedToDelegate", "critical", f"{ctx.name(u)} -> {ctx.name(v)}"))
        elif k == "AllowedToAct" and v in ctx.dcs and u not in ctx.tier0_members:
            rbcd_dc.append(ctx.edge_row(u, v, "AllowedToAct", "critical", f"{ctx.name(u)} -> {ctx.name(v)}"))

    add("DEL-UNCONSTRAINED-COMPUTER", "Non-DC computers trusted for unconstrained delegation", "critical",
        "Delegation", unc_comp,
        "These hosts cache the TGT of every account that authenticates to them; coercing a DC or admin to "
        "connect yields that TGT.",
        "Switch to constrained / resource-based delegation, and mark privileged accounts 'cannot be delegated'.",
        ["PingCastle P-UnconstrainedDelegation", "CISA/NSA AD compromises: Unconstrained delegation",
         "Tenable IOE: Dangerous Kerberos Delegation"])
    add("DEL-UNCONSTRAINED-USER", "User accounts trusted for unconstrained delegation", "critical", "Delegation",
        unc_user, "Same exposure as above, tied to a service account whose password can also be cracked.",
        "Remove TrustedForDelegation from the account.", ["PingCastle P-UnconstrainedDelegation"])
    add("DEL-CONSTRAINED-TO-DC", "Constrained delegation configured towards Domain Controllers", "critical",
        "Delegation", deleg_to_dc,
        "Whoever controls the delegating account can impersonate any user (incl. admins) to the DC service.",
        "Remove the msDS-AllowedToDelegateTo entries pointing at DCs; protect with 'cannot be delegated'.",
        ["Tenable IOE: Dangerous Kerberos Delegation"])
    add("DEL-RBCD-ON-DC", "Resource-based delegation configured on Domain Controllers by non-Tier-0 principals",
        "critical", "Delegation", rbcd_dc,
        "msDS-AllowedToActOnBehalfOfOtherIdentity on a DC lets the listed principal impersonate any user there.",
        "Clear the attribute on DCs and review who can write it.", ["Tenable IOE: Dangerous Kerberos Delegation"])
    add("DEL-PROTOCOL-TRANSITION", "Accounts allowed protocol transition (TrustedToAuthForDelegation)", "medium",
        "Delegation", s4u,
        "Protocol transition lets the account obtain tickets to its delegation targets for any user without "
        "that user authenticating.",
        "Prefer Kerberos-only constrained delegation, and keep the target list minimal.",
        ["PingCastle P-Delegated"])
    add("DEL-UNCONSTRAINED-DC", "Domain Controllers flagged for unconstrained delegation (expected)", "info",
        "Delegation", unc_dc, "DCs always carry this flag; listed only so it isn't mistaken for a finding.", "None.")


# --------------------------------------------------------------------------
# privileged groups
# --------------------------------------------------------------------------

def _group_by_prefix(ctx: _Ctx, *prefixes: str):
    return [n for n, d in ctx.g.nodes(data=True)
            if d.get("type") == "Group" and any((d.get("name") or "").upper().startswith(p) for p in prefixes)]


def _check_privileged_groups(ctx: _Ctx, add, skipped):
    g = ctx.g

    def members(gid):
        return nx.ancestors(ctx.member_h, gid)

    # Schema Admins
    schema = [ctx.node_row(m, member_of=ctx.name(gid)) for gid in _group_by_prefix(ctx, "SCHEMA ADMINS@")
              for m in members(gid)
              if ctx.ntype(m) in ("User", "Computer") and not ctx.name(m).upper().startswith("ADMINISTRATOR@")]
    add("PRIV-SCHEMA-ADMINS", "Schema Admins is not empty", "medium", "Privileged groups",
        schema,
        "Schema Admins should be empty except when a schema change is being made.",
        "Remove members; add temporarily when needed.", ["PingCastle P-SchemaAdmin"])

    # Backup / Server Operators: effectively Tier 0 (SeBackupPrivilege ->
    # NTDS.dit, service binPath -> SYSTEM on a DC). Flagged separately and
    # higher than the other legacy operator groups.
    crit_ops = []
    for gid in _group_by_prefix(ctx, "BACKUP OPERATORS@", "SERVER OPERATORS@"):
        for m in members(gid):
            if ctx.ntype(m) in ("User", "Computer", "Group"):
                crit_ops.append(ctx.node_row(m, f"{ctx.name(m)} (in {ctx.name(gid).split('@')[0]})",
                                             member_of=ctx.name(gid)))
    add("PRIV-BACKUP-SERVER-OPERATORS", "Backup/Server Operators have members", "high", "Privileged groups", crit_ops,
        "Backup Operators (SeBackupPrivilege -> read NTDS.dit/registry hives) and Server Operators "
        "(reconfigure a DC service binPath -> SYSTEM) are Tier-0-equivalent: membership alone is a path to domain compromise.",
        "Empty the groups; use delegated, task-scoped rights (or temporary PAM membership) instead.",
        ["PingCastle P-OperatorsEmpty", "Tenable IOE: Native Administrative Group Members", "CISA/NSA AD compromises"])

    # Account / Print Operators
    ops = []
    for gid in _group_by_prefix(ctx, "ACCOUNT OPERATORS@", "PRINT OPERATORS@"):
        for m in members(gid):
            if ctx.ntype(m) in ("User", "Computer"):
                ops.append(ctx.node_row(m, f"{ctx.name(m)} (in {ctx.name(gid).split('@')[0]})",
                                        member_of=ctx.name(gid)))
    add("PRIV-OPERATOR-GROUPS", "Legacy operator groups have members", "medium", "Privileged groups", ops,
        "Account/Print Operators can log on to DCs and have paths to Domain Admin; they should be empty.",
        "Empty the groups and use delegated, task-scoped rights instead.",
        ["PingCastle P-OperatorsEmpty", "Tenable IOE: Native Administrative Group Members"])

    # DnsAdmins
    dnsa = [ctx.node_row(m, member_of=ctx.name(gid)) for gid in _group_by_prefix(ctx, "DNSADMINS@")
            for m in members(gid) if ctx.ntype(m) in ("User", "Computer", "Group")]
    add("PRIV-DNSADMINS", "DnsAdmins has members", "high", "Privileged groups", dnsa,
        "DnsAdmins members can load a DLL into the DNS service running on Domain Controllers.",
        "Empty the group or restrict to a tightly-controlled admin set; treat as Tier 0.",
        ["Microsoft AD security best practices: privileged groups"])

    # Computers in privileged groups
    comp_priv = []
    for gid in ctx.tier0_groups - ctx.dc_group_ids:
        for m in members(gid):
            if ctx.ntype(m) == "Computer" and m not in ctx.dcs:
                comp_priv.append(ctx.node_row(m, f"{ctx.name(m)} (in {ctx.name(gid).split('@')[0]})",
                                              member_of=ctx.name(gid)))
    add("PRIV-COMPUTER-IN-ADMIN-GROUP", "Non-DC computer accounts in privileged groups", "high",
        "Privileged groups", comp_priv,
        "Anyone who controls the machine (or its account) inherits the group's rights.",
        "Remove the computer accounts from the privileged groups.", ["Tenable IOE: Native Administrative Group Members"])

    # Pre-Windows 2000 Compatible Access
    pw2k, pw2k_auth = [], []
    for gid in _group_by_prefix(ctx, "PRE-WINDOWS 2000 COMPATIBLE ACCESS@"):
        for u, v, k in g.in_edges(gid, keys=True):
            if k != "MemberOf":
                continue
            uname = ctx.name(u).upper()
            if uname.startswith(("EVERYONE", "ANONYMOUS")) or _sid_matches(u, ("S-1-1-0", "S-1-5-7")):
                pw2k.append(ctx.node_row(u, member_of=ctx.name(gid)))
            elif uname.startswith("AUTHENTICATED USERS") or _sid_matches(u, ("S-1-5-11",)) or ctx.is_broad(u):
                pw2k_auth.append(ctx.node_row(u, member_of=ctx.name(gid)))
    add("PRIV-PRE2000-ANONYMOUS", "Everyone / Anonymous in Pre-Windows 2000 Compatible Access", "high",
        "Privileged groups", pw2k,
        "This lets unauthenticated (null-session) clients enumerate users and groups.",
        "Remove Everyone / Anonymous Logon from the group.",
        ["PingCastle A-PreWin2000Anonymous", "Tenable IOE: Accounts Using a Pre-Windows 2000 Compatible Access Control"])
    add("PRIV-PRE2000-AUTHUSERS", "Authenticated Users in Pre-Windows 2000 Compatible Access", "low",
        "Privileged groups", pw2k_auth,
        "Grants every authenticated user read access to all user/group attributes; common default but not needed "
        "once pre-2000 systems are gone.",
        "Remove the member if no pre-Windows 2000 systems remain.",
        ["PingCastle A-PreWin2000Other"])

    # Admin sprawl
    admins = set()
    for gid in _group_by_prefix(ctx, "DOMAIN ADMINS@", "ENTERPRISE ADMINS@", "ADMINISTRATORS@"):
        admins |= {m for m in members(gid) if ctx.ntype(m) == "User" and g.nodes[m].get("enabled", True) is not False}
    if len(admins) > MAX_ADMINS:
        add("PRIV-ADMIN-SPRAWL", f"{len(admins)} enabled users hold Domain/Enterprise/built-in Administrator rights",
            "medium", "Privileged groups", [ctx.node_row(a) for a in admins],
            f"More than {MAX_ADMINS} standing admins widens the Tier-0 attack surface.",
            "Trim to the minimum, use just-in-time elevation / PAM.", ["PingCastle P-AdminNum", "Microsoft Enterprise Access Model"])


# --------------------------------------------------------------------------
# ACLs / control paths
# --------------------------------------------------------------------------

def _tier0_target_class(ctx: _Ctx, nid: str, tier0_ous: dict[str, str]) -> str | None:
    """'critical' for the crown jewels, 'high' for other Tier-0-adjacent objects, else None."""
    d = ctx.g.nodes.get(nid, {})
    t = d.get("type")
    if t == "Domain" or nid in ctx.tier0_groups or nid in ctx.dcs:
        return "critical"
    if t in ("OU", "Container"):
        if "ADMINSDHOLDER@" in (d.get("name") or "").upper():
            return "critical"
        return tier0_ous.get(nid)
    if nid in ctx.tier0_members or d.get("admincount"):
        return "high"
    return None


def _tier0_containers(ctx: _Ctx) -> dict[str, str]:
    out: dict[str, str] = {}
    for nid, d in ctx.g.nodes(data=True):
        if d.get("type") not in ("OU", "Container"):
            continue
        desc = ctx.descendants(nid)
        if desc & ctx.dcs:
            out[nid] = "critical"
        elif any(x in ctx.tier0_members and ctx.ntype(x) in ("User", "Group") for x in desc):
            out[nid] = "high"
    return out


def _check_acls(ctx: _Ctx, add, skipped):
    g = ctx.g
    tier0_ous = _tier0_containers(ctx)
    ctx.tier0_ous = tier0_ous  # reused by the GPO check

    crit, high, dcsync, broad_crit, broad_high, broad_admin, laps_broad = [], [], [], [], [], [], []

    for u, v, k in g.edges(keys=True):
        src_broad = ctx.is_broad(u)
        if k in CONTROL_RIGHTS:
            if u == v:
                continue
            tclass = _tier0_target_class(ctx, v, tier0_ous)
            line = ctx.edge_row(u, v, k, tclass or "")
            if src_broad:
                (broad_crit if tclass == "critical" else broad_high).append(line)
                continue
            if ctx.is_expected_controller(u):
                continue
            if k == "DCSync":
                dcsync.append(ctx.edge_row(u, v, k, tclass or "", f"{ctx.name(u)} ({ctx.ntype(u)})"))
            elif tclass == "critical":
                crit.append(line)
            elif tclass == "high":
                high.append(line)
        elif k in LAPS_GMSA_RIGHTS and src_broad:
            laps_broad.append(ctx.edge_row(u, v, k))
        elif k == "AdminTo":
            if src_broad:
                broad_admin.append(ctx.edge_row(u, v, "AdminTo"))
            elif v in ctx.dcs and not ctx.is_expected_controller(u):
                crit.append(ctx.edge_row(u, v, "AdminTo", "critical"))

    add("ACL-DCSYNC-NON-TIER0", "Non-Tier-0 principals can DCSync the domain", "critical", "ACLs / control paths",
        dcsync,
        "GetChanges + GetChangesAll on the domain lets the holder pull every password hash incl. krbtgt.",
        "Remove the replication rights from the domain head ACL; only DCs and designated sync accounts should hold them.",
        ["CISA/NSA AD compromises: DCSync", "Tenable IOE: Root Objects Permissions Allowing DCSync-Like Attacks"])
    add("ACL-EVERYONE-CONTROL-TIER0", "Everyone-like groups hold control rights over Tier-0 objects", "critical",
        "ACLs / control paths", broad_crit,
        "Every domain user effectively controls the target.",
        "Remove the ACE immediately and review who added it.", ["PingCastle P-ControlPathIndirectEveryone"])
    add("ACL-CONTROL-TIER0", "Non-Tier-0 principals control the domain, Tier-0 groups, DCs or AdminSDHolder",
        "critical", "ACLs / control paths", crit,
        "Control rights (or local admin on a DC) held outside Tier 0 are a direct path to domain compromise.",
        "Remove or tighten the ACEs; keep Tier-0 objects controllable by Tier-0 principals only.",
        ["Microsoft Enterprise Access Model", "PingCastle P-ControlPath*", "Tenable IOE: Domain Controllers Managed by Illegitimate Users"])
    add("ACL-EVERYONE-CONTROL", "Everyone-like groups hold control rights over other objects", "high",
        "ACLs / control paths", broad_high,
        "Rights granted to Domain Users / Authenticated Users / Domain Computers apply to everyone.",
        "Replace with a scoped group and the minimum right.", ["PingCastle P-ControlPathIndirectEveryone"])
    add("ACL-CONTROL-PRIV-OBJECTS", "Non-Tier-0 principals control privileged users or Tier-0 OUs", "high",
        "ACLs / control paths", high,
        "Control over an admin account (password reset, shadow credential, SPN write) or the OU holding them leads to takeover.",
        "Remove the delegation or move the privileged objects out of the delegated scope.",
        ["PingCastle P-Delegated", "Tenable IOE: Dangerous Sensitive Privileges"])
    add("ACL-EVERYONE-LOCAL-ADMIN", "Everyone-like groups are local admin on computers", "high", "ACLs / control paths",
        broad_admin, "Any domain user can administer these machines and harvest cached credentials there.",
        "Remove the group from local Administrators (check GPO restricted groups).", ["Tenable IOE: Local Administrative Account Management"])
    add("ACL-LAPS-GMSA-BROAD", "Everyone-like groups can read LAPS / gMSA passwords", "high", "ACLs / control paths",
        laps_broad, "Managed-password attributes are readable by every user.",
        "Restrict read access to the admin groups that manage the machines/accounts.",
        ["CISA/NSA AD compromises: Passwords"])


def _check_adcs(ctx: _Ctx, add, skipped):
    """AD CS ESC findings (certtemplates/enterprisecas), via the adcs module."""
    from .adcs import analyze as analyze_adcs
    graph = ctx.graph
    if not graph.cert_templates and not graph.enterprise_cas:
        skipped.append(("AD CS templates / CAs", "no certtemplates/enterprisecas files in this collection"))
        return
    for f in analyze_adcs(graph):
        add(f.rule_id, f.title, f.severity, "AD CS", f.rows or list(f.objects),
            f.detail, f.fix, f.refs)


def _check_gpo_ou_control(ctx: _Ctx, add, skipped):
    g = ctx.g
    tier0_ous = getattr(ctx, "tier0_ous", None) or _tier0_containers(ctx)

    # which GPOs apply to Tier-0: linked at the domain root or to an OU holding DCs / admins
    gpo_class: dict[str, str] = {}
    for u, v, k in g.edges(keys=True):
        if k != "GPLink" or ctx.ntype(u) != "GPO":
            continue
        if ctx.ntype(v) == "Domain":
            cls = "critical"
        else:
            cls = tier0_ous.get(v)
        if cls:
            prev = gpo_class.get(u)
            if prev != "critical":
                gpo_class[u] = cls

    crit, high = [], []
    for u, v, k in g.edges(keys=True):
        if k in CONTROL_RIGHTS and v in gpo_class and not ctx.is_expected_controller(u) and u != v:
            line = ctx.edge_row(u, v, k, gpo_class[v])
            (crit if gpo_class[v] == "critical" else high).append(line)
    add("GPO-CONTROL-TIER0", "Non-Tier-0 principals can edit GPOs applied to the domain root or Domain Controllers",
        "critical", "GPOs", crit,
        "GPO write access is code execution on every machine the GPO applies to, including DCs.",
        "Restrict GPO edit rights to Tier-0 admins; unlink or split any GPO delegated outward.",
        ["PingCastle P-DelegationGPOData", "Tenable IOE: Verify Sensitive GPO Objects and Files Permissions"])
    add("GPO-CONTROL-ADMIN-OU", "Non-Tier-0 principals can edit GPOs applied to OUs holding admin accounts", "high",
        "GPOs", high, "GPO write access gives code execution on machines/accounts under the linked OU.",
        "Restrict edit rights to the owning admin team.", ["PingCastle P-DelegationGPOData"])


# --------------------------------------------------------------------------
# sessions
# --------------------------------------------------------------------------

def _check_sessions(ctx: _Ctx, add, skipped):
    pairs: list[dict] = []
    for u, v, k in ctx.g.edges(keys=True):
        if k != "HasSession":
            continue
        if ctx.ntype(u) != "Computer" or u in ctx.dcs:
            continue
        if ctx.ntype(v) != "User" or v not in ctx.tier0_members:
            continue
        if ctx.g.nodes[v].get("enabled", True) is False:
            continue
        pairs.append(ctx.node_row(v, f"{ctx.name(v)} on {ctx.name(u)}", logged_on_computer=ctx.name(u),
                                  computer_os=_ci(ctx.g.nodes[u].get("props", {}), "operatingsystem") or ""))
    add("SESS-TIER0-ON-MEMBER", "Tier-0 accounts have sessions on non-DC computers", "high", "Credential exposure",
        pairs, "Admin credentials cached on workstations/servers can be harvested by anyone with admin on that host "
              "(tier-model violation).",
        "Enforce logon restrictions (deny logon / GPO user-rights) and use PAWs for Tier-0 administration.",
        ["PingCastle P-LogonDenied", "Tenable IOE: Logon Restrictions for Privileged Users", "Microsoft Enterprise Access Model"])


# --------------------------------------------------------------------------
# computers
# --------------------------------------------------------------------------

_OBSOLETE_OS = (
    (re.compile(r"windows (2000|nt)", re.I), "Windows 2000/NT", "high"),
    (re.compile(r"windows xp", re.I), "Windows XP", "high"),
    (re.compile(r"(server )?2003", re.I), "Windows Server 2003", "high"),
    (re.compile(r"vista", re.I), "Windows Vista", "high"),
    (re.compile(r"(server )?2008", re.I), "Windows Server 2008", "medium"),
    (re.compile(r"windows 7", re.I), "Windows 7", "medium"),
    (re.compile(r"windows 8", re.I), "Windows 8/8.1", "medium"),
    (re.compile(r"(server )?2012", re.I), "Windows Server 2012", "medium"),
)


def _check_computers(ctx: _Ctx, add, skipped):
    now = ctx.now
    obsolete: dict[tuple[str, str, bool], list[str]] = {}
    no_laps, stale = [], []
    total = 0
    laps_known = ctx.prop_collected("Computer", "haslaps")
    os_known = ctx.prop_collected("Computer", "operatingsystem")

    for nid, d, props in ctx.computers():
        name = d.get("name", nid)
        is_dc = nid in ctx.dcs
        os_name = _ci(props, "operatingsystem") or ""
        for rx, label, sev in _OBSOLETE_OS:
            if isinstance(os_name, str) and rx.search(os_name):
                if is_dc:
                    sev = "critical" if sev == "high" else "high"
                obsolete.setdefault((label, sev, is_dc), []).append(ctx.node_row(nid))
                break
        if not is_dc:
            total += 1
            if laps_known and not _truthy(_ci(props, "haslaps")):
                no_laps.append(ctx.node_row(nid))
        ll = _age_days(_num(props, "lastlogontimestamp"), now)
        if ll is not None and ll > DORMANT_DAYS and not is_dc:
            stale.append(ctx.node_row(nid, f"{name} ({int(ll)}d)", days_inactive=int(ll)))

    for (label, sev, is_dc), names in obsolete.items():
        add(f"OS-OBSOLETE-{'DC-' if is_dc else ''}{re.sub('[^A-Z0-9]+', '', label.upper())}",
            f"{'Domain Controllers' if is_dc else 'Computers'} running {label} (unsupported)", sev, "Computers",
            names, "No security updates; remote-exploit and credential-theft techniques are trivial against these hosts.",
            "Upgrade or isolate; remove from the domain if retired.",
            ["PingCastle S-OS-*, S-DC-*", "Tenable IOE: Computers Running an Obsolete OS"])
    add("COMP-NO-LAPS", f"{len(no_laps)} of {total} non-DC computers have no LAPS", "medium", "Computers", no_laps,
        "A shared local admin password gives lateral movement across every machine that uses it.",
        "Deploy Windows LAPS and restrict who can read the passwords.",
        ["Tenable IOE: Local Administrative Account Management", "CISA/NSA AD compromises: Passwords"])
    add("COMP-STALE", f"Computer accounts inactive for {DORMANT_DAYS}+ days", "low", "Computers", stale,
        "Stale machine accounts keep valid credentials and clutter the attack surface.",
        "Disable then delete inactive computer accounts.", ["PingCastle S-C-Inactive"])
    if not laps_known:
        skipped.append(("LAPS coverage", "no 'haslaps' property on computers in this collection"))
    if not os_known:
        skipped.append(("Obsolete OS", "no 'operatingsystem' property on computers in this collection"))


# --------------------------------------------------------------------------
# domain-level config
# --------------------------------------------------------------------------

def _check_domain_config(ctx: _Ctx, add, skipped):
    for did in ctx.domain_nodes:
        d = ctx.g.nodes[did]
        props = d.get("props", {})
        name = d.get("name", did)

        fl = str(_ci(props, "functionallevel", "") or "")
        m = re.search(r"(20\d\d)", fl)
        if m:
            year = int(m.group(1))
            r2 = "r2" in fl.lower()
            if year <= 2008:
                add("CFG-FUNCTIONAL-LEVEL", "Domain functional level is Windows Server 2008 R2 or older", "medium",
                    "Domain configuration", [{"object": f"{name} ({fl})", "domain": name, "setting": "functional level", "value": fl}],
                    "Newer security features (Protected Users, authentication silos, AES defaults, gMSA) are unavailable.",
                    "Retire old DCs and raise the functional level.",
                    ["PingCastle S-FunctionalLevel1", "Tenable IOE: Domains with an Outdated Functional Level"])
            elif year == 2012:
                add("CFG-FUNCTIONAL-LEVEL", "Domain functional level is Windows Server 2012 / 2012 R2", "low",
                    "Domain configuration", [{"object": f"{name} ({fl})", "domain": name, "setting": "functional level", "value": fl}],
                    "Authentication silos and other newer protections need 2016+.", "Raise the functional level.",
                    ["PingCastle S-FunctionalLevel3"])
        else:
            skipped.append(("Functional level", "'functionallevel' not present on domain object"))

        if _has(props, "machineaccountquota"):
            raw = _ci(props, "machineaccountquota")
            try:
                maq_val = int(raw)
            except (TypeError, ValueError):
                maq_val = 0
            if maq_val > 0:
                add("CFG-MAQ", "ms-DS-MachineAccountQuota is above 0", "medium", "Domain configuration",
                    [{"object": f"{name} (quota {maq_val})", "domain": name,
                      "setting": "ms-DS-MachineAccountQuota", "value": maq_val}],
                    "Any authenticated user can join machines to the domain, which feeds RBCD / relay chains.",
                    "Set the quota to 0 and delegate joining to a dedicated group.",
                    ["PingCastle S-ADRegistration", "Tenable IOE: Users Allowed to Join Computers to the Domain",
                     "CISA/NSA AD compromises: MachineAccountQuota"])
        else:
            skipped.append(("MachineAccountQuota", "not collected (needs a recent SharpHound CE)"))

        if _has(props, "minpwdlength"):
            try:
                ml = int(_ci(props, "minpwdlength"))
            except (TypeError, ValueError):
                ml = None
            if ml is not None and ml < 12:
                add("CFG-PWD-LENGTH", f"Minimum password length is {ml}", "high" if ml < 8 else "medium",
                    "Domain configuration", [{"object": name, "domain": name, "setting": "minimum password length", "value": ml}],
                    "Short minimum length makes spraying and cracking far cheaper.",
                    "Raise to 14+ characters (and use banned-password lists).",
                    ["Tenable IOE: Application of Weak Password Policies", "Microsoft AD security best practices"])
        if _has(props, "pwdproperties"):
            try:
                pp = int(_ci(props, "pwdproperties"))
            except (TypeError, ValueError):
                pp = None
            if pp is not None and not pp & 1:
                add("CFG-PWD-COMPLEXITY", "Password complexity is not enforced", "medium", "Domain configuration",
                    [{"object": name, "domain": name, "setting": "password complexity", "value": "off"}],
                    "Complexity requirements are off in the default domain policy.",
                    "Enable complexity or switch to long passphrases + banned-password protection.",
                    ["Tenable IOE: Application of Weak Password Policies"])
        if _has(props, "lockoutthreshold"):
            try:
                lt = int(_ci(props, "lockoutthreshold"))
            except (TypeError, ValueError):
                lt = None
            if lt == 0:
                add("CFG-NO-LOCKOUT", "Account lockout is disabled", "medium", "Domain configuration",
                    [{"object": name, "domain": name, "setting": "lockout threshold", "value": 0}],
                    "Unlimited password guesses against any account.",
                    "Set a lockout threshold (e.g. 5-10) with a sensible observation window.",
                    ["CISA/NSA AD compromises: Password spraying"])
        for p in ("minpwdlength", "lockoutthreshold"):
            if not _has(props, p):
                skipped.append((f"Domain password policy ({p})", "not collected by this collector version"))
                break


# --------------------------------------------------------------------------
# trusts
# --------------------------------------------------------------------------

def _check_trusts(ctx: _Ctx, add, skipped):
    no_filter, listing = [], []
    for did in ctx.domain_nodes:
        src = ctx.name(did)
        for t in ctx.g.nodes[did].get("trusts", []) or []:
            if not isinstance(t, dict):
                continue
            target = t.get("TargetDomainName") or t.get("TargetDomainSid") or "?"
            ttype = str(t.get("TrustType", "?"))
            direction = str(t.get("TrustDirection", "?"))
            sidf = t.get("SidFilteringEnabled")
            label = f"{src} <-> {target} (type {ttype}, direction {direction}, transitive {t.get('IsTransitive', '?')})"
            row = {"object": label, "domain": src, "trusted_domain": target, "trust_type": ttype,
                   "direction": direction, "transitive": t.get("IsTransitive", ""),
                   "sid_filtering": sidf if sidf is not None else ""}
            listing.append(row)
            intra_forest = ttype.lower() in ("parentchild", "0", "crosslink", "1", "treeroot", "2")
            if sidf is False and not intra_forest:
                no_filter.append(row)
    add("TRUST-NO-SID-FILTERING", "External/forest trusts without SID filtering", "high", "Trusts", no_filter,
        "Without SID filtering a compromised trusted domain can forge SIDHistory for privileged SIDs in this domain.",
        "Enable SID filtering / quarantine (netdom trust ... /quarantine:yes) unless a migration needs it.",
        ["PingCastle T-SIDFiltering", "Tenable IOE: Dangerous Trust Relationships"])
    add("TRUST-LIST", "Trust relationships found", "info", "Trusts", listing,
        "Review every trust for necessity, direction and transitivity.", "Remove unused trusts.",
        ["PingCastle T-*"])
