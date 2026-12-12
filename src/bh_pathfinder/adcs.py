"""
AD CS (Active Directory Certificate Services) ESC checks.

BloodHound CE / SharpHound collect `certtemplates`, `enterprisecas`,
`rootcas`, `aiacas` and `ntauthstores` files; `ingest.py` parses them into
structured records on the graph (templates with their enrol/control
principals, CAs with their CA-security ACEs and enabled templates). This
module turns those records into the classic Certipy "ESC" findings.

Only the privilege-escalation templates that are actually *enabled* on a CA
are flagged, and enrolment-based ESCs require a principal below Tier 0 (ideally
an everyone-like group) to be able to enrol - otherwise the template is just a
normal admin template, not a finding.

Each finding carries a ready-to-run Certipy command. Nothing here contacts the
CA; it is pure analysis of the collected data.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .graphmodel import BHGraph

# EKU OIDs
EKU_CLIENT_AUTH = "1.3.6.1.5.5.7.3.2"
EKU_SMARTCARD_LOGON = "1.3.6.1.4.1.311.20.2.2"
EKU_PKINIT_CLIENT = "1.3.6.1.5.5.7.3.4"      # secure email / also seen for auth
EKU_ANY_PURPOSE = "2.5.29.37.0"
EKU_CERT_REQUEST_AGENT = "1.3.6.1.4.1.311.20.2.1"
AUTH_EKUS = {EKU_CLIENT_AUTH, EKU_SMARTCARD_LOGON, EKU_PKINIT_CLIENT, "1.3.6.1.5.2.3.4"}

# well-known "everyone-like" / low-priv principals (SID suffixes + name hints)
_BROAD_SUFFIXES = ("S-1-1-0", "S-1-5-11", "-513", "-515", "S-1-5-32-545")
_BROAD_NAMES = ("EVERYONE@", "AUTHENTICATED USERS@", "DOMAIN USERS@",
                "DOMAIN COMPUTERS@", "USERS@")
# principals that are already Tier 0 (so their control/enrol is not a finding)
_TIER0_SUFFIXES = ("-512", "-518", "-519", "-516", "-526", "-527",
                   "-S-1-5-32-544", "-S-1-5-32-548", "-S-1-5-32-549",
                   "-S-1-5-32-550", "-S-1-5-32-551", "S-1-5-18", "S-1-5-9")
_TIER0_NAMES = ("DOMAIN ADMINS@", "ENTERPRISE ADMINS@", "SCHEMA ADMINS@",
                "ADMINISTRATORS@", "DOMAIN CONTROLLERS@", "KEY ADMINS@",
                "ENTERPRISE KEY ADMINS@")


@dataclass
class AdcsFinding:
    rule_id: str
    severity: str
    title: str
    objects: list[str]
    detail: str
    fix: str
    command: str
    refs: list[str] = field(default_factory=list)
    rows: list[dict] = field(default_factory=list)
    enrollable_by_anyone: bool = False


def _truthy(v) -> bool:
    if isinstance(v, str):
        return v.strip().lower() in ("true", "1", "yes")
    return bool(v)


def _as_list(v) -> list:
    return v if isinstance(v, list) else ([] if v is None else [v])


def _ci(props: dict, key: str, default=None):
    if not isinstance(props, dict):
        return default
    for k, val in props.items():
        if k.lower() == key.lower():
            return val
    return default


def _name(graph: BHGraph, sid: str) -> str:
    return graph.g.nodes.get(sid.upper(), {}).get("name", sid)


def _is_broad(graph: BHGraph, sid: str) -> bool:
    s = sid.upper()
    if any(s.endswith(suf) for suf in _BROAD_SUFFIXES):
        return True
    name = (_name(graph, sid) or "").upper()
    return any(name.startswith(h) for h in _BROAD_NAMES)


def _is_tier0(graph: BHGraph, sid: str) -> bool:
    s = sid.upper()
    if any(s.endswith(suf) for suf in _TIER0_SUFFIXES):
        return True
    name = (_name(graph, sid) or "").upper()
    return any(name.startswith(h) for h in _TIER0_NAMES)


def _ekus(props: dict) -> set[str]:
    out = set()
    for key in ("effectiveekus", "ekus"):
        for e in _as_list(_ci(props, key)):
            if isinstance(e, str):
                out.add(e)
    return out


def _has_auth(props: dict) -> bool:
    if _truthy(_ci(props, "authenticationenabled")):
        return True
    ekus = _ekus(props)
    return bool(ekus & AUTH_EKUS) or EKU_ANY_PURPOSE in ekus or not ekus


def analyze(graph: BHGraph) -> list[AdcsFinding]:
    """Compute ESC findings from the ingested AD CS records."""
    if not graph.cert_templates and not graph.enterprise_cas:
        return []

    enabled: set[str] = set()
    for ca in graph.enterprise_cas:
        enabled.update(ca.get("enabled_templates") or [])
    # EDITF_ATTRIBUTESUBJECTALTNAME2 on any CA (ESC6) makes every enrollable
    # auth template behave like ESC1 regardless of ENROLLEE_SUPPLIES_SUBJECT.
    esc6_cas = [ca for ca in graph.enterprise_cas if _truthy(ca.get("san_enabled"))]

    findings: list[AdcsFinding] = []

    for tmpl in graph.cert_templates:
        oid = tmpl["oid"]
        name = tmpl["name"]
        props = tmpl.get("props", {})
        # a template not published on any CA cannot be enrolled
        is_enabled = oid in enabled or not graph.enterprise_cas
        enrollers = tmpl.get("enroll", [])
        low_enrollers = [(s, t) for (s, t) in enrollers if not _is_tier0(graph, s)]
        broad_enrollers = [(s, t) for (s, t) in low_enrollers if _is_broad(graph, s)]
        anyone = bool(broad_enrollers)
        enroll_names = sorted({_name(graph, s) for s, _ in (broad_enrollers or low_enrollers)})
        manager_approval = _truthy(_ci(props, "requiresmanagerapproval"))
        co_sign = _ci(props, "authorizedsignatures")
        try:
            co_sign = int(co_sign)
        except (TypeError, ValueError):
            co_sign = 0
        ess = _truthy(_ci(props, "enrolleesuppliessubject"))
        auth = _has_auth(props)
        ekus = _ekus(props)
        nose = _truthy(_ci(props, "nosecurityextension"))

        def _sev(base_critical_if_anyone="critical", otherwise="high"):
            return base_critical_if_anyone if anyone else otherwise

        enroll_clause = ("any authenticated user" if anyone
                         else "a non-Tier-0 principal (" + ", ".join(enroll_names[:4]) + ")")

        # ESC1
        if is_enabled and low_enrollers and ess and auth and not manager_approval and co_sign == 0:
            findings.append(AdcsFinding(
                "ADCS-ESC1", _sev(), "ESC1: enrollee-supplies-subject auth template",
                [name],
                f"Template {name} allows {enroll_clause} to enrol, supplies its own subject "
                "(ENROLLEE_SUPPLIES_SUBJECT), has a client-authentication EKU, needs no manager "
                "approval and no authorized signatures - an enroller can request a certificate for "
                "an arbitrary UPN (e.g. a Domain Admin) and authenticate as them.",
                "Disable ENROLLEE_SUPPLIES_SUBJECT, require manager approval, or restrict enrolment.",
                f"certipy req -u USER@DOMAIN -p PASS -ca <CA> -template {name.split('@')[0]} "
                "-upn administrator@DOMAIN   # then: certipy auth -pfx administrator.pfx",
                ["Certipy ESC1", "SpecterOps Certified Pre-Owned"],
                rows=[{"object": name, "template": name, "manager_approval": manager_approval,
                       "enrollee_supplies_subject": ess, "enrollable_by_anyone": anyone}],
                enrollable_by_anyone=anyone))

        # ESC2 (Any Purpose or no EKU)
        if is_enabled and low_enrollers and not manager_approval and (EKU_ANY_PURPOSE in ekus or not ekus):
            findings.append(AdcsFinding(
                "ADCS-ESC2", _sev(), "ESC2: Any-Purpose / no-EKU template",
                [name],
                f"Template {name} has the Any-Purpose EKU (or no EKU restriction) and is enrollable by "
                f"{enroll_clause} without manager approval - the issued certificate can be used for any "
                "purpose, including client authentication / request-agent abuse.",
                "Set a specific, minimal EKU and require manager approval.",
                f"certipy req -u USER@DOMAIN -p PASS -ca <CA> -template {name.split('@')[0]}",
                ["Certipy ESC2"],
                rows=[{"object": name, "template": name, "enrollable_by_anyone": anyone}],
                enrollable_by_anyone=anyone))

        # ESC3 (Certificate Request Agent)
        if is_enabled and low_enrollers and not manager_approval and EKU_CERT_REQUEST_AGENT in ekus:
            findings.append(AdcsFinding(
                "ADCS-ESC3", _sev(), "ESC3: Enrollment Agent template",
                [name],
                f"Template {name} grants the Certificate Request Agent EKU to {enroll_clause} - the "
                "holder can request an enrolment-agent certificate and then enrol on behalf of any user.",
                "Remove the Certificate Request Agent EKU or restrict enrolment and require approval.",
                f"certipy req -u USER@DOMAIN -p PASS -ca <CA> -template {name.split('@')[0]}  # agent cert, "
                "then certipy req ... -on-behalf-of 'DOMAIN\\administrator' -pfx agent.pfx",
                ["Certipy ESC3"],
                rows=[{"object": name, "template": name, "enrollable_by_anyone": anyone}],
                enrollable_by_anyone=anyone))

        # ESC9 (no security extension)
        if is_enabled and low_enrollers and nose and auth:
            findings.append(AdcsFinding(
                "ADCS-ESC9", _sev("high", "medium"), "ESC9: no-security-extension template",
                [name],
                f"Template {name} has CT_FLAG_NO_SECURITY_EXTENSION set and a client-auth EKU, enrollable by "
                f"{enroll_clause}. Combined with write access over a victim account's userPrincipalName it "
                "allows certificate-based impersonation that bypasses the strong-mapping (StrongCertificateBindingEnforcement) control.",
                "Remove CT_FLAG_NO_SECURITY_EXTENSION from the template.",
                f"certipy req -u USER@DOMAIN -p PASS -ca <CA> -template {name.split('@')[0]}  # after setting the victim UPN",
                ["Certipy ESC9"],
                rows=[{"object": name, "template": name, "enrollable_by_anyone": anyone}],
                enrollable_by_anyone=anyone))

        # ESC4 (dangerous write control over a template)
        esc4_rows = []
        for sid, ptype, right in tmpl.get("controllers", []):
            if _is_tier0(graph, sid):
                continue
            esc4_rows.append({"object": name, "template": name, "principal": _name(graph, sid),
                              "right": right, "enrollable_by_anyone": _is_broad(graph, sid)})
        if esc4_rows:
            any_broad = any(r["enrollable_by_anyone"] for r in esc4_rows)
            who = sorted({r["principal"] for r in esc4_rows})[:4]
            findings.append(AdcsFinding(
                "ADCS-ESC4", "critical" if any_broad else "high",
                "ESC4: writable certificate template", [name],
                f"Template {name} is writable by non-Tier-0 principal(s) ({', '.join(who)}). The holder can "
                "reconfigure it into an ESC1 template (enable ENROLLEE_SUPPLIES_SUBJECT, add a client-auth EKU, "
                "drop manager approval) and then enrol as any user.",
                "Remove the write ACEs; certificate templates are Tier-0 objects.",
                f"certipy template -u USER@DOMAIN -p PASS -template {name.split('@')[0]} -write-default-configuration "
                "   # reconfigure, then certipy req ... -upn administrator@DOMAIN",
                ["Certipy ESC4"],
                rows=esc4_rows, enrollable_by_anyone=any_broad))

        # ESC6: EDITF flag on CA makes this (enrollable, auth) template ESC1-like
        if is_enabled and low_enrollers and auth and esc6_cas and not manager_approval:
            ca_names = ", ".join(sorted(c["name"] for c in esc6_cas))
            findings.append(AdcsFinding(
                "ADCS-ESC6", _sev(), "ESC6: CA allows SAN in any request",
                [name],
                f"CA(s) {ca_names} have EDITF_ATTRIBUTESUBJECTALTNAME2 enabled, so a specified SAN is honoured on "
                f"any request. Template {name} is enrollable by {enroll_clause} with a client-auth EKU, so an "
                "enroller can set an arbitrary SAN/UPN and impersonate a privileged user.",
                "Disable EDITF_ATTRIBUTESUBJECTALTNAME2 on the CA (certutil -setreg ...) and restart certsvc.",
                f"certipy req -u USER@DOMAIN -p PASS -ca <CA> -template {name.split('@')[0]} -upn administrator@DOMAIN",
                ["Certipy ESC6"],
                rows=[{"object": name, "template": name, "enrollable_by_anyone": anyone}],
                enrollable_by_anyone=anyone))

    # ESC7: non-Tier-0 principal holds ManageCA / ManageCertificates on a CA
    for ca in graph.enterprise_cas:
        esc7_rows = []
        for sid, ptype, right in ca.get("ca_security", []):
            if right in ("ManageCA", "ManageCertificates") and not _is_tier0(graph, sid):
                esc7_rows.append({"object": ca["name"], "ca": ca["name"],
                                  "principal": _name(graph, sid), "right": right})
        if esc7_rows:
            who = sorted({r["principal"] for r in esc7_rows})[:4]
            findings.append(AdcsFinding(
                "ADCS-ESC7", "high", "ESC7: CA administration rights held below Tier 0",
                [ca["name"]],
                f"Non-Tier-0 principal(s) ({', '.join(who)}) hold ManageCA/ManageCertificates on {ca['name']}. "
                "A CA admin can enable EDITF_ATTRIBUTESUBJECTALTNAME2 (-> ESC6) or approve a held request, leading "
                "to arbitrary-SAN certificate issuance.",
                "Restrict CA administration to Tier-0 accounts only.",
                f"certipy ca -u USER@DOMAIN -p PASS -ca {ca['name'].split('@')[0]} -enable-template <t>  "
                "# or approve a pending request",
                ["Certipy ESC7"],
                rows=esc7_rows))

    return _merge_by_rule(findings)


_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _merge_by_rule(findings: list[AdcsFinding]) -> list[AdcsFinding]:
    """Collapse one-finding-per-template into one finding per ESC rule (many
    objects/rows), matching the audit's convention and keeping the output from
    exploding on a CA-wide issue like ESC6."""
    order: list[str] = []
    buckets: dict[str, list[AdcsFinding]] = {}
    for f in findings:
        if f.rule_id not in buckets:
            buckets[f.rule_id] = []
            order.append(f.rule_id)
        buckets[f.rule_id].append(f)

    merged: list[AdcsFinding] = []
    for rule_id in order:
        group = buckets[rule_id]
        first = group[0]
        objs = sorted({o for f in group for o in f.objects})
        rows = [r for f in group for r in f.rows]
        sev = min((f.severity for f in group), key=lambda s: _SEV_RANK.get(s, 9))
        anyone = any(f.enrollable_by_anyone for f in group)
        count = len(objs)
        if count > 1:
            sample = ", ".join(objs[:5]) + (f", +{count - 5} more" if count > 5 else "")
            detail = (f"{count} object(s) match {first.rule_id} ({first.title.split(':', 1)[-1].strip()}): "
                      f"{sample}. {first.detail.split('.', 1)[-1].strip()}")
        else:
            detail = first.detail
        merged.append(AdcsFinding(
            rule_id=rule_id, severity=sev, title=first.title, objects=objs,
            detail=detail, fix=first.fix, command=first.command, refs=first.refs,
            rows=rows, enrollable_by_anyone=anyone))
    merged.sort(key=lambda f: (_SEV_RANK.get(f.severity, 9), f.rule_id))
    return merged
