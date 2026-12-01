"""
Broad Active Directory misconfiguration audit - a superset of quickwins.py,
organised the way commercial/community AD security scanners organise their
own rule lists, so results read the same way a PingCastle/Tenable/Purple
Knight report does.

Every rule below is cross-checked against at least one of:
  - PingCastle's Healthcheck rule list (Stale Objects / Privileged Accounts
    / Trust / Anomalies categories) - https://pingcastle.com/PingCastleFiles/ad_hc_rules_list.html
  - Tenable's Active Directory "Indicators of Exposure" - https://www.tenable.com/ad-indicators/ioe
  - NSA/CISA's "Top Ten Cybersecurity Misconfigurations" (AD-relevant items,
    via Semperis's breakdown) - https://www.semperis.com/blog/nsa-top-ten-cybersecurity-misconfigurations/
  - NVISO's "Most common Active Directory misconfigurations" - https://blog.nviso.eu/2023/10/26/most-common-active-directory-misconfigurations-and-default-settings-that-put-your-organization-at-risk/

Each finding below cites which of those it corresponds to, as `source`.

Deliberately NOT included (needs data a BloodHound-family collector
doesn't gather, so there's nothing in the ingested graph to check):
GPO *content* (only GPO objects/links/ACEs are ingested, not their
settings), DNS configuration, WSUS, Exchange, SYSVOL replication
transport, msDS-SupportedEncryptionTypes (AES/RC4 enforcement - not
collected by bloodhound-python/SharpHound/nxc), machine account quota,
password-policy GPOs, and ADCS template content beyond what ingest.py
already skips (see README limitations).
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field

from .graphmodel import BHGraph
from .quickwins import _ci_bool, _is_privileged  # reuse, not reimplement

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# Rough day thresholds used by PingCastle/Tenable for "stale" checks.
INACTIVE_DAYS = 180
COMPUTER_PWD_STALE_DAYS = 90
USER_PWD_STALE_DAYS = 365
KRBTGT_STALE_DAYS_MEDIUM = 180
KRBTGT_STALE_DAYS_HIGH = 365

PASSWORD_IN_DESCRIPTION_RE = re.compile(r"pass(word|wd)?\s*[:=]", re.IGNORECASE)


@dataclass
class MisconfigFinding:
    category: str  # "Privileged Accounts" | "Stale Objects" | "Trust & Delegation" | "Anomalies"
    rule_id: str
    title: str
    severity: str  # critical | high | medium | low | info
    target: str
    detail: str
    source: str
    remediation: str = ""


def _now() -> float:
    return time.time()


def _age_days(epoch_seconds) -> float | None:
    """None for any 'no value' sentinel. BloodHound represents an unset
    lastlogon/lastlogontimestamp/pwdlastset as 0, -1, or (confirmed against
    real SharpHound CE output) -11644473600 - the Windows FILETIME epoch
    (1601-01-01) expressed as a Unix timestamp, i.e. "never". Any value at
    or before the Unix epoch can't be a real logon/password-set time, so
    treat <= 0 as unset rather than special-casing each sentinel."""
    try:
        value = float(epoch_seconds)
    except (TypeError, ValueError):
        return None
    if value <= 0:
        return None
    return (_now() - value) / 86400.0


def _ci_get(props: dict, key: str, default=None):
    lower_map = {k.lower(): v for k, v in props.items()} if isinstance(props, dict) else {}
    return lower_map.get(key.lower(), default)


def _group_members_upper_names(graph: BHGraph, name_hint: str) -> set[str]:
    """Names (upper, no @domain) of members of the first group whose name
    contains name_hint."""
    g = graph.g
    for nid, data in g.nodes(data=True):
        if data.get("type") != "Group":
            continue
        if name_hint in (data.get("name") or "").upper():
            members = set()
            for u, _, k in g.in_edges(nid, keys=True):
                if k == "MemberOf":
                    members.add((g.nodes.get(u, {}).get("name") or "").upper().split("@")[0])
            return members
    return set()


def _is_builtin_system_account(name: str) -> bool:
    name = name.upper()
    return name.startswith("KRBTGT") or name.startswith("GUEST@") or name == "GUEST"


# --------------------------------------------------------------------------
# Privileged Accounts
# --------------------------------------------------------------------------

def _rules_privileged_accounts(graph: BHGraph) -> list[MisconfigFinding]:
    findings = []
    g = graph.g
    protected_users = _group_members_upper_names(graph, "PROTECTED USERS")

    for nid, data in g.nodes(data=True):
        if data.get("type") != "User":
            continue
        name = data.get("name", nid)
        props = data.get("props", {})
        admincount = bool(data.get("admincount"))
        enabled = data.get("enabled", True)
        short = name.upper().split("@")[0]

        if not admincount:
            continue
        if _is_builtin_system_account(name):
            continue

        # PA-01: privileged account not marked "sensitive" (not-delegatable).
        sensitive = _ci_get(props, "sensitive")
        if sensitive is False:
            findings.append(MisconfigFinding(
                category="Privileged Accounts", rule_id="PA-01",
                title="Privileged account can be delegated",
                severity="high", target=f"user {name}",
                detail=f"{name} is a privileged (admincount) account without 'Account is "
                       "sensitive and cannot be delegated' set. A compromised service that "
                       "this account authenticates to via delegation can impersonate it.",
                source="NVISO: privileged accounts allowed for delegation",
                remediation="Enable 'This account is sensitive and cannot be delegated' "
                            "(userAccountControl NOT_DELEGATED bit) on this account.",
            ))

        # PA-02: privileged account not in Protected Users.
        if enabled and short not in protected_users:
            findings.append(MisconfigFinding(
                category="Privileged Accounts", rule_id="PA-02",
                title="Privileged account not in Protected Users group",
                severity="high", target=f"user {name}",
                detail=f"{name} is privileged but isn't a member of Protected Users, so it "
                       "can still authenticate with NTLM, unconstrained/constrained delegation, "
                       "and cacheable long-lived Kerberos tickets - all usable attack surface "
                       "that Protected Users membership removes.",
                source="Tenable IOE: Protected Users Group Not Used",
                remediation="Add this account to the built-in Protected Users group "
                            "(test for application-compatibility impact first).",
            ))

        # PA-03: disabled account still sitting in a privileged group.
        if not enabled:
            findings.append(MisconfigFinding(
                category="Privileged Accounts", rule_id="PA-03",
                title="Disabled account still in a privileged group",
                severity="low", target=f"user {name}",
                detail=f"{name} is disabled but still carries admincount/privileged-group "
                       "membership - leftover access that should be cleaned up.",
                source="Tenable IOE: Disabled Accounts in Privileged Groups",
                remediation="Remove this disabled account from privileged groups.",
            ))

        # PA-04: privileged account with a non-expiring password.
        if enabled and _ci_bool(props, "pwdneverexpires"):
            findings.append(MisconfigFinding(
                category="Privileged Accounts", rule_id="PA-04",
                title="Privileged account password never expires",
                severity="medium", target=f"user {name}",
                detail=f"{name} is privileged and its password never rotates.",
                source="PingCastle S-PwdNeverExpires",
                remediation="Enforce password expiry (or move to gMSA/LAPS-managed credentials "
                            "for service accounts).",
            ))

        # PA-07: privileged account carrying SID history.
        sidhistory = _ci_get(props, "sidhistory") or []
        if enabled and sidhistory:
            findings.append(MisconfigFinding(
                category="Privileged Accounts", rule_id="PA-07",
                title="Privileged account has a SID History value set",
                severity="high", target=f"user {name}",
                detail=f"{name} carries {len(sidhistory)} SID history entrie(s) "
                       f"({sidhistory}). If left over from a migration (rather than active, "
                       "intended use), this is classic SID-history-injection persistence.",
                source="Tenable IOE: Accounts With a Dangerous SID History Attribute / "
                       "PingCastle S-SIDHistory",
                remediation="Confirm each SID history value is a legitimate, still-needed "
                            "migration artifact; remove it with ADSIEdit/PowerShell otherwise.",
            ))

        # PA-09: privileged account stale (inactive) but still enabled.
        lastlogon = _ci_get(props, "lastlogontimestamp") or _ci_get(props, "lastlogon")
        age = _age_days(lastlogon)
        if enabled and age is not None and age > INACTIVE_DAYS:
            findings.append(MisconfigFinding(
                category="Privileged Accounts", rule_id="PA-09",
                title="Privileged account inactive but still enabled",
                severity="medium", target=f"user {name}",
                detail=f"{name} is privileged, enabled, and hasn't logged on in "
                       f"~{int(age)} days - a stale account that's still fully usable "
                       "if its credentials leak.",
                source="PingCastle S-Inactive / NSA-CISA: inactive enabled admin accounts",
                remediation="Disable or remove the account if it's genuinely unused.",
            ))

    # PA-10: password-looking text in a description field (any account -
    # this one's severity doesn't depend on privilege, a leaked password
    # is a leaked password).
    for nid, data in g.nodes(data=True):
        if data.get("type") not in ("User", "Computer"):
            continue
        props = data.get("props", {})
        desc = _ci_get(props, "description") or ""
        if desc and PASSWORD_IN_DESCRIPTION_RE.search(desc):
            findings.append(MisconfigFinding(
                category="Privileged Accounts", rule_id="PA-10",
                title="Possible password stored in account description",
                severity="critical", target=f"{data.get('type')} {data.get('name', nid)}",
                detail=f"{data.get('name', nid)}'s description field reads: {desc!r} - looks "
                       "like it may contain a literal password. Any authenticated user can "
                       "read description fields by default.",
                source="NVISO: passwords stored in account descriptions",
                remediation="Move the credential to a password manager/vault and clear the "
                            "description field immediately.",
            ))

    return findings


# --------------------------------------------------------------------------
# Stale Objects
# --------------------------------------------------------------------------

def _rules_stale_objects(graph: BHGraph) -> list[MisconfigFinding]:
    findings = []
    g = graph.g

    for nid, data in g.nodes(data=True):
        node_type = data.get("type")
        if node_type not in ("User", "Computer"):
            continue
        name = data.get("name", nid)
        props = data.get("props", {})
        enabled = data.get("enabled", True)
        if not enabled or _is_builtin_system_account(name):
            continue

        lastlogon = _ci_get(props, "lastlogontimestamp") or _ci_get(props, "lastlogon")
        age = _age_days(lastlogon)
        if age is not None and age > INACTIVE_DAYS:
            rule = "SO-01" if node_type == "User" else "SO-02"
            findings.append(MisconfigFinding(
                category="Stale Objects", rule_id=rule,
                title=f"Inactive but enabled {node_type.lower()} account",
                severity="low", target=f"{node_type} {name}",
                detail=f"{name} hasn't logged on in ~{int(age)} days but is still enabled.",
                source="PingCastle S-Inactive / S-C-Inactive",
                remediation="Disable or remove the account if no longer needed.",
            ))

        pwdlastset = _ci_get(props, "pwdlastset")
        pwd_age = _age_days(pwdlastset)
        if pwd_age is not None:
            if node_type == "Computer" and pwd_age > COMPUTER_PWD_STALE_DAYS:
                findings.append(MisconfigFinding(
                    category="Stale Objects", rule_id="SO-03",
                    title="Computer password not rotated recently",
                    severity="medium", target=f"Computer {name}",
                    detail=f"{name}'s machine account password hasn't changed in "
                           f"~{int(pwd_age)} days (default rotation is 30 days) - possibly "
                           "offline, orphaned, or has secure channel issues.",
                    source="PingCastle S-PwdLastSet-90",
                    remediation="Investigate why the machine isn't rotating its password "
                                "(powered off, network-isolated, or broken trust relationship).",
                ))
            elif node_type == "User" and pwd_age > USER_PWD_STALE_DAYS:
                findings.append(MisconfigFinding(
                    category="Stale Objects", rule_id="SO-05b",
                    title="User password not changed in over a year",
                    severity="low", target=f"User {name}",
                    detail=f"{name}'s password hasn't been changed in ~{int(pwd_age)} days.",
                    source="PingCastle: Accounts Using Old Passwords",
                    remediation="Enforce periodic password rotation or move to MFA/passwordless.",
                ))

        if enabled and _ci_bool(props, "passwordnotreqd"):
            findings.append(MisconfigFinding(
                category="Stale Objects", rule_id="SO-04",
                title="Account allows an empty password (PASSWD_NOTREQD)",
                severity="high", target=f"{node_type} {name}",
                detail=f"{name} has the PASSWD_NOTREQD flag set, so AD's password-length "
                       "policy doesn't apply to it - it may have no password at all.",
                source="Tenable IOE: Account with Possible Empty Password / "
                       "PingCastle S-PwdNotRequired",
                remediation="Clear PASSWD_NOTREQD and set a strong password.",
            ))

        if node_type == "User" and enabled and not _is_privileged(graph, nid) \
                and _ci_bool(props, "pwdneverexpires"):
            findings.append(MisconfigFinding(
                category="Stale Objects", rule_id="SO-06",
                title="Non-privileged account password never expires",
                severity="low", target=f"User {name}",
                detail=f"{name}'s password never expires.",
                source="PingCastle S-PwdNeverExpires",
                remediation="Enforce password expiry, or document as an intentional "
                            "service-account exception.",
            ))

    # krbtgt rotation age.
    for nid, data in g.nodes(data=True):
        if data.get("type") != "User":
            continue
        name = (data.get("name") or "")
        if not name.upper().startswith("KRBTGT"):
            continue
        age = _age_days(_ci_get(data.get("props", {}), "pwdlastset"))
        if age is None:
            continue
        if age > KRBTGT_STALE_DAYS_HIGH:
            findings.append(MisconfigFinding(
                category="Stale Objects", rule_id="SO-07",
                title="krbtgt password not rotated in over a year",
                severity="high", target=f"User {name}",
                detail=f"{name}'s password is ~{int(age)} days old. A stale krbtgt hash "
                       "widens the usable lifetime of a Golden Ticket if it's ever stolen.",
                source="NVISO: krbtgt password age (avg. ~1855 days observed) / common "
                       "AD audit practice",
                remediation="Rotate krbtgt twice, a few hours apart, following Microsoft's "
                            "documented procedure (never just once - see KB on krbtgt reset).",
            ))
        elif age > KRBTGT_STALE_DAYS_MEDIUM:
            findings.append(MisconfigFinding(
                category="Stale Objects", rule_id="SO-07",
                title="krbtgt password aging",
                severity="medium", target=f"User {name}",
                detail=f"{name}'s password is ~{int(age)} days old.",
                source="NVISO: krbtgt password age / common AD audit practice",
                remediation="Plan a krbtgt rotation (twice, a few hours apart).",
            ))

    return findings


# --------------------------------------------------------------------------
# Trust & Delegation
# --------------------------------------------------------------------------

BROAD_PRINCIPAL_HINTS = ("EVERYONE", "DOMAIN USERS", "AUTHENTICATED USERS", "ANONYMOUS LOGON")
DANGEROUS_RIGHTS = {
    "GenericAll", "GenericWrite", "WriteDacl", "WriteOwner", "AllExtendedRights",
    "ForceChangePassword", "AddMember", "AddSelf", "DCSync", "ReadLAPSPassword",
    "ReadGMSAPassword", "AddKeyCredentialLink", "AddAllowedToAct",
}


def _rules_trust_and_delegation(graph: BHGraph) -> list[MisconfigFinding]:
    findings = []
    g = graph.g

    # TR-02: broad/legacy principals in Pre-Windows 2000 Compatible Access.
    pre2k_members = set()
    for nid, data in g.nodes(data=True):
        if data.get("type") == "Group" and "PRE-WINDOWS 2000" in (data.get("name") or "").upper():
            for u, _, k in g.in_edges(nid, keys=True):
                if k == "MemberOf":
                    pre2k_members.add(g.nodes.get(u, {}).get("name", u))
            if pre2k_members:
                hits = [m for m in pre2k_members if any(h in m.upper() for h in BROAD_PRINCIPAL_HINTS)
                        or "S-1-5-11" in m.upper() or "S-1-1-0" in m.upper()]
                if hits:
                    findings.append(MisconfigFinding(
                        category="Trust & Delegation", rule_id="TR-02",
                        title="Broad/legacy principal in Pre-Windows 2000 Compatible Access",
                        severity="medium", target=f"Group {data.get('name')}",
                        detail=f"{', '.join(hits)} grants broad read access to user/group "
                               "attributes (legacy NT4-compatibility behaviour) that modern "
                               "domains shouldn't need.",
                        source="Tenable IOE: Accounts Using a Pre-Windows 2000 Compatible "
                               "Access Control",
                        remediation="Remove Authenticated Users/Everyone from this group "
                                    "unless a specific legacy application requires it.",
                    ))

    # TR-03/TR-04: broad principal, or any non-Tier-0 principal specifically
    # on a GPO, holding a dangerous right. Tier-0 principals (Domain Admins,
    # Enterprise Admins, Administrators, ...) are EXPECTED to hold these -
    # that's not a misconfiguration, so they're excluded via _is_privileged
    # on the *source* principal, not the target.
    for u, v, k, edata in g.edges(keys=True, data=True):
        if k not in DANGEROUS_RIGHTS:
            continue
        src_data = g.nodes.get(u, {})
        dst_data = g.nodes.get(v, {})
        src_name = (src_data.get("name") or "").upper()
        is_broad = any(h in src_name for h in BROAD_PRINCIPAL_HINTS)
        is_gpo_target = dst_data.get("type") == "GPO"
        src_privileged = _is_privileged(graph, u)

        if is_broad:
            # Everyone/Domain Users/Authenticated Users holding a dangerous
            # right anywhere is always worth flagging.
            severity = "critical" if (is_gpo_target or _is_privileged(graph, v)) else "high"
            rule = "TR-04" if is_gpo_target else "TR-03"
            title = f"Broad principal holds {k} on {'a GPO' if is_gpo_target else 'a sensitive object'}"
        elif is_gpo_target and not src_privileged:
            # A specific, non-Tier-0 principal (not a broad group, not
            # Domain/Enterprise Admins) has edit rights on a GPO.
            severity = "critical"
            rule = "TR-04"
            title = f"Non-Tier-0 principal holds {k} on a GPO"
        else:
            continue

        findings.append(MisconfigFinding(
            category="Trust & Delegation", rule_id=rule,
            title=title,
            severity=severity,
            target=f"{dst_data.get('type', '?')} {dst_data.get('name', v)}",
            detail=f"{src_data.get('name', u)} holds {k} on {dst_data.get('name', v)}."
                   + (" Editing this GPO pushes attacker-controlled settings/scripts to "
                      "every computer it's linked to." if is_gpo_target else ""),
            source="NVISO/NSA-CISA: GPO abuse via weak delegation" if is_gpo_target
                   else "PingCastle/Tenable: dangerous ACL rights held by broad groups",
            remediation="Remove the ACE or move the GPO/object's delegation to Tier-0-only "
                        "principals.",
        ))

    # AN-04/TR: constrained delegation with protocol transition.
    for nid, data in g.nodes(data=True):
        if data.get("type") not in ("User", "Computer"):
            continue
        props = data.get("props", {})
        name = data.get("name", nid)
        if _ci_bool(props, "trustedtoauth"):
            out_delegate = [v for _, v, k in g.out_edges(nid, keys=True) if k == "AllowedToDelegate"]
            if out_delegate:
                targets = ", ".join(g.nodes.get(t, {}).get("name", t) for t in out_delegate)
                findings.append(MisconfigFinding(
                    category="Trust & Delegation", rule_id="TR-05",
                    title="Constrained delegation with protocol transition (T2A4D)",
                    severity="high", target=f"{data.get('type')} {name}",
                    detail=f"{name} is trusted to authenticate as any user (protocol "
                           f"transition) to: {targets}. If compromised, it can impersonate "
                           "any domain user against those services with no prior "
                           "authentication from that user.",
                    source="PingCastle/MITRE ATT&CK T1134.001-adjacent delegation abuse",
                    remediation="Use constrained delegation without protocol transition "
                                "(Kerberos-only) unless transition is specifically required.",
                ))

    return findings


# --------------------------------------------------------------------------
# Anomalies
# --------------------------------------------------------------------------

def _rules_anomalies(graph: BHGraph) -> list[MisconfigFinding]:
    findings = []
    g = graph.g

    for nid, data in g.nodes(data=True):
        node_type = data.get("type")
        if node_type not in ("User", "Computer"):
            continue
        name = data.get("name", nid)
        props = data.get("props", {})
        enabled = data.get("enabled", True)
        if not enabled:
            continue

        # AN-01/AN-02: unconstrained delegation.
        if data.get("unconstrained_delegation") or _ci_bool(props, "unconstraineddelegation"):
            from .quickwins import _is_domain_controller
            if node_type == "Computer" and not _is_domain_controller(graph, nid):
                findings.append(MisconfigFinding(
                    category="Anomalies", rule_id="AN-01",
                    title="Computer configured for unconstrained delegation",
                    severity="critical", target=f"Computer {name}",
                    detail=f"{name} is trusted for unconstrained delegation (and isn't a DC).",
                    source="PingCastle/Tenable: unconstrained delegation on non-DC systems; "
                           "NVISO: found in >25% of audited orgs",
                    remediation="Switch to constrained delegation (ideally without protocol "
                                "transition), or Resource-Based Constrained Delegation.",
                ))
            elif node_type == "User":
                findings.append(MisconfigFinding(
                    category="Anomalies", rule_id="AN-02",
                    title="User account configured for unconstrained delegation",
                    severity="critical", target=f"User {name}",
                    detail=f"{name} is a user principal trusted for unconstrained delegation - "
                           "unusual and high-impact if anything authenticates to a service "
                           "running under this account.",
                    source="PingCastle: delegation checks (user-level is the rarer case)",
                    remediation="Remove unconstrained delegation from this account unless "
                                "there's a specific, documented reason.",
                ))

        # AN-03: resource-based constrained delegation configured.
        allowed_to_act_sources = [u for u, _, k in g.in_edges(nid, keys=True) if k == "AllowedToAct"]
        if allowed_to_act_sources:
            principals = ", ".join(g.nodes.get(s, {}).get("name", s) for s in allowed_to_act_sources)
            findings.append(MisconfigFinding(
                category="Anomalies", rule_id="AN-03",
                title="Resource-based constrained delegation (RBCD) configured",
                severity="medium", target=f"{node_type} {name}",
                detail=f"{principals} can impersonate any domain user against {name} via RBCD.",
                source="PingCastle/MITRE ATT&CK T1134.001: RBCD exposure",
                remediation="Confirm this RBCD configuration is intentional and the source "
                            "principal(s) are trustworthy; remove if not.",
            ))

    # AN-05: domain/forest functional level below a modern baseline.
    for nid, data in g.nodes(data=True):
        if data.get("type") != "Domain":
            continue
        props = data.get("props", {})
        level = _ci_get(props, "functionallevel")
        if level is None:
            continue
        level_num = None
        try:
            level_num = int(str(level).strip())
        except ValueError:
            # e.g. "2008 R2" style strings - pull the first 4-digit year.
            m = re.search(r"(19|20)\d{2}", str(level))
            if m:
                level_num = int(m.group(0))
        if level_num is not None and level_num < 2016:
            findings.append(MisconfigFinding(
                category="Anomalies", rule_id="AN-05",
                title="Domain functional level below 2016",
                severity="low", target=f"Domain {data.get('name', nid)}",
                detail=f"Functional level is {level} - missing security features added in "
                       "newer functional levels (e.g. better Kerberos armoring support).",
                source="PingCastle S-FunctionalLevel",
                remediation="Raise the domain/forest functional level once every DC is upgraded "
                            "to a version that supports it.",
            ))

    return findings


def find_misconfigs(graph: BHGraph) -> list[MisconfigFinding]:
    findings = []
    findings += _rules_privileged_accounts(graph)
    findings += _rules_stale_objects(graph)
    findings += _rules_trust_and_delegation(graph)
    findings += _rules_anomalies(graph)
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.category, f.rule_id))
    return findings


def severity_counts(findings: list[MisconfigFinding]) -> dict[str, int]:
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return counts


def risk_score(findings: list[MisconfigFinding]) -> int:
    """A simple, transparent weighting of our own (NOT PingCastle's
    proprietary 0-100 formula, which this does not attempt to reproduce) -
    critical=10, high=5, medium=2, low=1, info=0 per finding, uncapped."""
    weights = {"critical": 10, "high": 5, "medium": 2, "low": 1, "info": 0}
    return sum(weights.get(f.severity, 0) for f in findings)
