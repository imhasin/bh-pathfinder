"""
Ingest BloodHound collector output (bloodhound-python, SharpHound /
SharpHound CE, and NetExec's `nxc ldap ... -M bloodhound`) into a BHGraph.

All three collectors write the same on-disk format: one zip (or loose
.json files) containing a *_users.json, *_computers.json, *_groups.json,
*_domains.json, *_gpos.json, *_ous.json, *_containers.json, each shaped as:

    {"data": [ {...object...}, ... ], "meta": {"type": "...", "count": N}}

Keys inside each object use BloodHound's TitleCase convention
(ObjectIdentifier, Properties, Aces, Members, ...). We read defensively
(case-insensitive fallback) since collector versions have drifted slightly
over time.
"""

from __future__ import annotations

import json
import os
import sys
import stat
import zipfile
import zlib
from pathlib import Path

from .graphmodel import BHGraph
from .safeio import strip_control

# Upper bound on a single JSON file / zip member (uncompressed). Real
# collections of very large forests run to a few hundred MB per file;
# BH_PATHFINDER_MAX_JSON_MB raises it if one ever legitimately needs more.
_MAX_ENV = "BH_PATHFINDER_MAX_JSON_MB"
MAX_JSON_BYTES = int(os.environ.get(_MAX_ENV, "2048")) * 1024 * 1024
MAX_ZIP_TOTAL_BYTES = 4 * MAX_JSON_BYTES

# ACE RightNames that represent a usable control primitive worth an edge.
# (Local/ValidateReadControl-only and generic noise ACEs are skipped.)
ACE_RIGHTS_OF_INTEREST = {
    "Owns",
    "GenericAll",
    "GenericWrite",
    "WriteOwner",
    "WriteDacl",
    "AllExtendedRights",
    "ForceChangePassword",
    "AddMember",
    "AddSelf",
    "AddAllowedToAct",
    "ReadLAPSPassword",
    "ReadGMSAPassword",
    "SyncLAPSPassword",
    "AddKeyCredentialLink",
    "WriteSPN",
    "WriteAccountRestrictions",
    "GetChanges",
    "GetChangesAll",
    "GetChangesInFilteredSet",
    "DumpSMSAPassword",
    # AD CS template control (enables ESC4 -> reconfigure into ESC1)
    "WritePKIEnrollmentFlag",
    "WritePKINameFlag",
}

# Control rights worth an edge when they sit on an AD CS object (template/CA).
# "Enroll"/"ManageCA"/"ManageCertificates" are intentionally NOT turned into
# graph edges (they are enrolment/CA-admin capabilities, not object takeover);
# they are kept in the structured AD CS records for the ESC checks instead.
_ADCS_CONTROL_RIGHTS = {
    "Owns", "GenericAll", "GenericWrite", "WriteOwner", "WriteDacl",
    "AllExtendedRights", "WritePKIEnrollmentFlag", "WritePKINameFlag",
}


# Local group RID -> BloodHound edge (SharpHound v6 LocalGroups).
LOCAL_GROUP_RID_EDGES = {
    "-544": "AdminTo",       # Administrators
    "-555": "CanRDP",        # Remote Desktop Users
    "-562": "ExecuteDCOM",   # Distributed COM Users
    "-580": "CanPSRemote",   # Remote Management Users
}

# Top-level object keys the ingester reads, plus keys that are metadata only.
# Anything else that is non-empty is reported once per run (schema drift guard).
CONSUMED_KEYS = {
    "ObjectIdentifier", "Properties", "Aces", "Members", "PrimaryGroupSID", "AllowedToDelegate",
    "AllowedToAct", "LocalAdmins", "LocalGroups", "PSRemoteUsers", "RemoteDesktopUsers", "DcomUsers",
    "SQLAdmins", "Sessions", "Links", "ChildObjects", "Trusts", "CARegistryData", "EnabledCertTemplates",
}
_MAX_SCHEMA_KEYS = 1000   # distinct ignored fields tracked per run
_MAX_SCHEMA_WARN = 20     # shown in the stderr warning
METADATA_KEYS = {
    "IsDeleted", "IsACLProtected", "Status", "DomainSID", "IsDC", "ContainedBy", "InheritanceHashes",
    "UnresolvedMembers",
}


def _has_content(val) -> bool:
    """True if a collector field carries data (ignores empty lists, status flags, Collected=True).

    Iterative with a node budget: field values are attacker-shaped JSON, so a
    deeply nested or huge value must not recurse or scan without bound."""
    stack, budget = [val], 10_000
    while stack and budget > 0:
        budget -= 1
        cur = stack.pop()
        if isinstance(cur, bool) or cur is None:
            continue
        if isinstance(cur, (list, tuple)):
            if cur:
                return True
            continue
        if isinstance(cur, dict):
            stack.extend(v for k, v in cur.items() if k not in ("Collected", "FailureReason"))
            continue
        if isinstance(cur, str):
            if cur.strip():
                return True
            continue
        return True
    return bool(stack)  # budget spent on a still-unscanned value: treat as content


def _ci_get(d: dict, *keys, default=None):
    """Case-insensitive, multi-alias dict lookup."""
    if not isinstance(d, dict):
        return default
    lower_map = {k.lower(): v for k, v in d.items()}
    for k in keys:
        if k.lower() in lower_map:
            return lower_map[k.lower()]
    return default


def _results_list(d, key):
    """BloodHound often wraps collections as {"Results": [...], "Collected":
    bool} and sometimes as a bare list, depending on collector version."""
    val = _ci_get(d, key, default=None)
    if val is None:
        return []
    if isinstance(val, dict):
        return _as_list(val.get("Results") or val.get("results"))
    return _as_list(val)


_BAD_JSON = object()


def _parse_json(raw: bytes):
    """Decode one collector file. Returns _BAD_JSON instead of raising for
    anything malformed: invalid UTF-8/UTF-16, truncated or non-JSON data, and
    pathologically deep nesting (json raises RecursionError on that)."""
    if len(raw) > MAX_JSON_BYTES:
        return _BAD_JSON
    try:
        try:
            return json.loads(raw)  # bytes: json detects UTF-8/16/32 itself
        except UnicodeDecodeError:
            # mostly-UTF-8 with a few bad bytes (seen in descriptions): keep the rest
            return json.loads(raw.decode("utf-8-sig", errors="replace"))
    except (ValueError, RecursionError):  # JSONDecodeError is a ValueError
        return _BAD_JSON


def _safe(text: str) -> str:
    """File and member names are attacker-chosen: no terminal escapes on stderr."""
    return strip_control(text)


def _as_list(val) -> list:
    """Collector output is attacker-influenced: a field that should be a list
    but holds a number/string/dict is treated as empty instead of crashing
    (iterating a string would also turn each character into an object id)."""
    return val if isinstance(val, list) else []


def _sid(val):
    """An object id is a non-empty string; anything else is ignored."""
    return val if isinstance(val, str) and val.strip() else None


def _display_name(props: dict, fallback: str) -> str:
    name = _ci_get(props, "name", default=None)
    return name if isinstance(name, str) and name else fallback


class Ingestor:
    def __init__(self) -> None:
        self.ignored_keys: dict = {}
        self.graph = BHGraph()

    # -- entry points ---------------------------------------------------

    def ingest_path(self, path: str) -> BHGraph:
        p = Path(path)
        if p.is_dir():
            for f in sorted(p.glob("*.json")):
                self._ingest_json_file(f)
        elif p.suffix.lower() == ".zip":
            self._ingest_zip(p)
        elif p.suffix.lower() == ".json":
            self._ingest_json_file(p)
        else:
            raise ValueError(f"Unrecognised input (expected .zip, .json, or a directory): {path}")
        self._postprocess_dcsync()
        return self.graph

    def ingest_many(self, paths: list[str]) -> BHGraph:
        for path in paths:
            self.ingest_path(path)
        self.graph.ignored_keys = dict(self.ignored_keys)
        if self.ignored_keys and not os.environ.get("BHPF_QUIET_SCHEMA"):
            ranked = sorted(self.ignored_keys.items(), key=lambda kv: (-kv[1], kv[0]))
            shown = ranked[:_MAX_SCHEMA_WARN]
            items = ", ".join(f"{t}.{k[:64]} x{n}" for (t, k), n in shown)
            more = len(ranked) - len(shown)
            if more:
                items += f", ... and {more} more"
            print(f"[!] collector fields not modelled (ignored): {_safe(items)}", file=sys.stderr)
        return self.graph

    # -- file plumbing ----------------------------------------------------

    def _ingest_zip(self, zpath: Path) -> None:
        # Nothing is extracted to disk (no zip-slip); members are parsed in
        # memory, so the uncompressed size is capped to stop a zip bomb from
        # exhausting RAM. zipfile never reads past a member's declared size.
        total = 0
        try:
            zf = zipfile.ZipFile(zpath)
        except (zipfile.BadZipFile, OSError) as exc:
            raise ValueError(f"{zpath}: not a readable zip ({exc})") from exc
        with zf:
            for info in zf.infolist():
                name = info.filename
                if info.is_dir() or not name.lower().endswith(".json"):
                    continue
                if info.file_size > MAX_JSON_BYTES:
                    print(f"[!] skipping {name} in {zpath.name}: {info.file_size} bytes uncompressed "
                          f"exceeds limit ({MAX_JSON_BYTES}; raise with {_MAX_ENV})", file=sys.stderr)
                    continue
                total += info.file_size
                if total > MAX_ZIP_TOTAL_BYTES:
                    raise ValueError(f"{zpath}: total uncompressed JSON exceeds {MAX_ZIP_TOTAL_BYTES} bytes "
                                     f"(possible zip bomb; raise with {_MAX_ENV})")
                try:
                    with zf.open(info) as fh:
                        payload = _parse_json(fh.read(MAX_JSON_BYTES + 1))
                except (zipfile.BadZipFile, zlib.error, EOFError, NotImplementedError, OSError, RuntimeError) as exc:
                    # corrupt/encrypted member, bad CRC, unsupported compression
                    print(f"[!] skipping {_safe(name)} in {zpath.name}: {exc}", file=sys.stderr)
                    continue
                if payload is _BAD_JSON:
                    print(f"[!] skipping {_safe(name)} in {zpath.name}: not valid JSON", file=sys.stderr)
                    continue
                self._ingest_payload(payload, name)

    def _ingest_json_file(self, jpath: Path) -> None:
        try:
            st = jpath.stat()
        except OSError as exc:  # dangling symlink, symlink loop, permissions
            print(f"[!] skipping {_safe(str(jpath))}: {exc.strerror or exc}", file=sys.stderr)
            return
        if not stat.S_ISREG(st.st_mode):
            # a FIFO blocks forever and /dev/zero never ends (st_size is 0 for both)
            print(f"[!] skipping {_safe(str(jpath))}: not a regular file", file=sys.stderr)
            return
        if st.st_size > MAX_JSON_BYTES:
            print(f"[!] skipping {_safe(str(jpath))}: larger than {MAX_JSON_BYTES} bytes (raise with {_MAX_ENV})",
                  file=sys.stderr)
            return
        try:
            # O_NONBLOCK + fstat closes the stat/open race: if the path was swapped
            # for a FIFO in between, opening it doesn't block and it's refused here
            fd = os.open(jpath, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
            with os.fdopen(fd, "rb") as fh:
                if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                    print(f"[!] skipping {_safe(str(jpath))}: not a regular file", file=sys.stderr)
                    return
                payload = _parse_json(fh.read(MAX_JSON_BYTES + 1))
        except OSError as exc:
            print(f"[!] skipping {_safe(str(jpath))}: {exc.strerror or exc}", file=sys.stderr)
            return
        if payload is _BAD_JSON:
            print(f"[!] skipping {_safe(str(jpath))}: not valid JSON", file=sys.stderr)
            return
        self._ingest_payload(payload, jpath.name)

    def _ingest_payload(self, payload: dict, filename: str) -> None:
        if not isinstance(payload, dict):
            return
        data = _ci_get(payload, "data", default=None)
        meta = _ci_get(payload, "meta", default={}) or {}
        obj_type = _ci_get(meta, "type", default="")
        obj_type = obj_type.lower() if isinstance(obj_type, str) else ""
        if not isinstance(data, list):
            return
        if not obj_type:
            obj_type = self._guess_type_from_filename(filename)

        dispatch = {
            "users": self._ingest_user,
            "computers": self._ingest_computer,
            "groups": self._ingest_group,
            "domains": self._ingest_domain,
            "gpos": self._ingest_gpo,
            "ous": self._ingest_ou,
            "containers": self._ingest_container,
            "certtemplates": self._ingest_certtemplate,
            "enterprisecas": self._ingest_enterpriseca,
            "rootcas": self._ingest_adcs_ca_object,
            "aiacas": self._ingest_adcs_ca_object,
            "ntauthstores": self._ingest_adcs_ca_object,
        }
        handler = dispatch.get(obj_type)
        if not handler:
            return
        for obj in data:
            if isinstance(obj, dict):
                handler(obj)
                for key, val in obj.items():
                    if key in CONSUMED_KEYS or key in METADATA_KEYS:
                        continue
                    slot = (obj_type, key)
                    if slot not in self.ignored_keys and len(self.ignored_keys) >= _MAX_SCHEMA_KEYS:
                        continue  # bounded: hostile files can carry any number of distinct keys
                    if _has_content(val):
                        self.ignored_keys[slot] = self.ignored_keys.get(slot, 0) + 1

    @staticmethod
    def _guess_type_from_filename(filename: str) -> str:
        name = filename.lower()
        # order matters: check the longer AD CS names before the generic ones
        for t in ("certtemplates", "enterprisecas", "rootcas", "aiacas", "ntauthstores",
                  "users", "computers", "groups", "domains", "gpos", "ous", "containers"):
            if t in name:
                return t
        return ""

    # -- per-object-type handlers ----------------------------------------

    def _common_fields(self, obj: dict):
        oid = _sid(_ci_get(obj, "ObjectIdentifier", "objectid", default=None))
        props = _ci_get(obj, "Properties", "properties", default={})
        return oid, (props if isinstance(props, dict) else {})

    def _ingest_aces(self, obj: dict, target_oid: str) -> None:
        aces = _as_list(_ci_get(obj, "Aces", "aces", default=None))
        for ace in aces:
            if not isinstance(ace, dict):
                continue
            right = _ci_get(ace, "RightName", "right", default=None)
            if not isinstance(right, str) or right not in ACE_RIGHTS_OF_INTEREST:
                continue
            principal = _sid(_ci_get(ace, "PrincipalSID", "principalsid", default=None))
            ptype = _ci_get(ace, "PrincipalType", "principaltype", default="Base")
            ptype = ptype if isinstance(ptype, str) and ptype else "Base"
            if not principal:
                continue
            self.graph.ensure_node(principal, ptype)
            self.graph.add_edge(principal, target_oid, right, source_props=ace)

    def _ingest_user(self, obj: dict) -> None:
        oid, props = self._common_fields(obj)
        if not oid:
            return
        name = _display_name(props, oid)
        enabled = _ci_get(props, "enabled", default=True)
        highvalue = bool(_ci_get(props, "highvalue", default=False))
        admincount = bool(_ci_get(props, "admincount", default=False))
        self.graph.add_node(oid, "User", name, enabled=enabled, highvalue=highvalue,
                             admincount=admincount, props=props)
        self._ingest_aces(obj, oid)

        primary_group = _sid(_ci_get(obj, "PrimaryGroupSID", "primarygroupsid", default=None))
        if primary_group:
            self.graph.add_edge(oid, primary_group, "MemberOf")
            self.graph.g.nodes[oid.upper()]["primarygroup"] = primary_group.upper()

        for spn_target in _as_list(_ci_get(obj, "AllowedToDelegate", "allowedtodelegate", default=None)):
            target_id = spn_target.get("ObjectIdentifier") if isinstance(spn_target, dict) else None
            if target_id:
                self.graph.add_edge(oid, target_id, "AllowedToDelegate")

        if _ci_get(props, "unconstraineddelegation", default=False):
            # Represent as a self-loop-free marker edge target = itself via a
            # synthetic "domain" style flag; stored as a node prop instead
            # since there's no target object for unconstrained delegation.
            self.graph.g.nodes[oid.upper()]["unconstrained_delegation"] = True

    def _ingest_computer(self, obj: dict) -> None:
        oid, props = self._common_fields(obj)
        if not oid:
            return
        name = _display_name(props, oid)
        enabled = _ci_get(props, "enabled", default=True)
        highvalue = bool(_ci_get(props, "highvalue", default=False))
        admincount = bool(_ci_get(props, "admincount", default=False))
        self.graph.add_node(oid, "Computer", name, enabled=enabled, highvalue=highvalue,
                             admincount=admincount, props=props)
        if _ci_get(props, "unconstraineddelegation", default=False):
            self.graph.g.nodes[oid.upper()]["unconstrained_delegation"] = True
        self._ingest_aces(obj, oid)

        primary_group = _sid(_ci_get(obj, "PrimaryGroupSID", "primarygroupsid", default=None))
        if primary_group:
            self.graph.add_edge(oid, primary_group, "MemberOf")
            self.graph.g.nodes[oid.upper()]["primarygroup"] = primary_group.upper()

        for spn_target in _as_list(_ci_get(obj, "AllowedToDelegate", "allowedtodelegate", default=None)):
            target_id = spn_target.get("ObjectIdentifier") if isinstance(spn_target, dict) else None
            if target_id:
                self.graph.add_edge(oid, target_id, "AllowedToDelegate")

        for entry in _results_list(obj, "LocalAdmins"):
            principal = entry.get("ObjectIdentifier") if isinstance(entry, dict) else entry
            ptype = entry.get("ObjectType", "Base") if isinstance(entry, dict) else "Base"
            if principal:
                self.graph.ensure_node(principal, ptype)
                self.graph.add_edge(principal, oid, "AdminTo")

        # SharpHound CE v6 (and bloodhound-ce-python) report local group membership
        # under LocalGroups, keyed by the local group's well-known RID, instead of
        # the pre-v6 LocalAdmins/RemoteDesktopUsers/... arrays read above and below.
        for lg in _as_list(_ci_get(obj, "LocalGroups", "localgroups", default=None)):
            if not isinstance(lg, dict):
                continue
            lg_id = str(lg.get("ObjectIdentifier") or "").upper()
            edge_type = next((e for suffix, e in LOCAL_GROUP_RID_EDGES.items() if lg_id.endswith(suffix)), None)
            if not edge_type:
                continue
            for entry in _as_list(lg.get("Results")):
                principal = entry.get("ObjectIdentifier") if isinstance(entry, dict) else entry
                if principal:
                    self.graph.ensure_node(principal, entry.get("ObjectType", "Base") if isinstance(entry, dict) else "Base")
                    self.graph.add_edge(principal, oid, edge_type)

        for entry in _results_list(obj, "PSRemoteUsers"):
            principal = entry.get("ObjectIdentifier") if isinstance(entry, dict) else entry
            if principal:
                self.graph.ensure_node(principal, entry.get("ObjectType", "Base") if isinstance(entry, dict) else "Base")
                self.graph.add_edge(principal, oid, "CanPSRemote")

        for entry in _results_list(obj, "RemoteDesktopUsers"):
            principal = entry.get("ObjectIdentifier") if isinstance(entry, dict) else entry
            if principal:
                self.graph.ensure_node(principal, entry.get("ObjectType", "Base") if isinstance(entry, dict) else "Base")
                self.graph.add_edge(principal, oid, "CanRDP")

        for entry in _results_list(obj, "DcomUsers"):
            principal = entry.get("ObjectIdentifier") if isinstance(entry, dict) else entry
            if principal:
                self.graph.ensure_node(principal, entry.get("ObjectType", "Base") if isinstance(entry, dict) else "Base")
                self.graph.add_edge(principal, oid, "ExecuteDCOM")

        for entry in _results_list(obj, "SQLAdmins"):
            principal = entry.get("ObjectIdentifier") if isinstance(entry, dict) else entry
            if principal:
                self.graph.ensure_node(principal, entry.get("ObjectType", "Base") if isinstance(entry, dict) else "Base")
                self.graph.add_edge(principal, oid, "SQLAdmin")

        for entry in _results_list(obj, "Sessions"):
            # computer -[HasSession]-> user : computer currently holds that
            # user's session/credential material.
            user_sid = entry.get("UserSID") if isinstance(entry, dict) else None
            if user_sid:
                self.graph.ensure_node(user_sid, "User")
                self.graph.add_edge(oid, user_sid, "HasSession")

        for entry in _results_list(obj, "AllowedToAct"):
            principal = entry.get("ObjectIdentifier") if isinstance(entry, dict) else entry
            if principal:
                ptype = entry.get("ObjectType", "Computer") if isinstance(entry, dict) else "Computer"
                self.graph.ensure_node(principal, ptype)
                self.graph.add_edge(principal, oid, "AllowedToAct")

    def _ingest_group(self, obj: dict) -> None:
        oid, props = self._common_fields(obj)
        if not oid:
            return
        name = _display_name(props, oid)
        highvalue = bool(_ci_get(props, "highvalue", default=False))
        admincount = bool(_ci_get(props, "admincount", default=False))
        self.graph.add_node(oid, "Group", name, highvalue=highvalue, admincount=admincount, props=props)
        self._ingest_aces(obj, oid)

        for member in _as_list(_ci_get(obj, "Members", "members", default=None)):
            member_id = member.get("ObjectIdentifier") if isinstance(member, dict) else member
            member_type = member.get("ObjectType", "Base") if isinstance(member, dict) else "Base"
            if member_id:
                self.graph.ensure_node(member_id, member_type)
                self.graph.add_edge(member_id, oid, "MemberOf")

    def _ingest_domain(self, obj: dict) -> None:
        oid, props = self._common_fields(obj)
        if not oid:
            return
        name = _display_name(props, oid)
        self.graph.add_node(oid, "Domain", name, highvalue=True, props=props)
        self.graph.domain_sid = oid
        self._ingest_aces(obj, oid)

        for trust in _as_list(_ci_get(obj, "Trusts", "trusts", default=None)):
            target = trust.get("TargetDomainSid") if isinstance(trust, dict) else None
            if target:
                self.graph.ensure_node(target, "Domain")
                self.graph.add_edge(oid, target, "TrustedBy")
        # keep the raw trust attributes (direction/type/SID filtering) for the audit
        self.graph.g.nodes[oid.upper()]["trusts"] = [
            t for t in (_as_list(_ci_get(obj, "Trusts", "trusts", default=None))) if isinstance(t, dict)
        ]
        for link in _as_list(_ci_get(obj, "Links", "links", default=None)):
            gpo_id = link.get("GUID") if isinstance(link, dict) else None
            if gpo_id:
                self.graph.ensure_node(gpo_id, "GPO")
                self.graph.add_edge(gpo_id, oid, "GPLink")

    def _ingest_gpo(self, obj: dict) -> None:
        oid, props = self._common_fields(obj)
        if not oid:
            return
        name = _display_name(props, oid)
        self.graph.add_node(oid, "GPO", name, props=props)
        self._ingest_aces(obj, oid)

    def _ingest_ou(self, obj: dict) -> None:
        oid, props = self._common_fields(obj)
        if not oid:
            return
        name = _display_name(props, oid)
        self.graph.add_node(oid, "OU", name, props=props)
        self._ingest_aces(obj, oid)
        for child in _as_list(_ci_get(obj, "ChildObjects", "childobjects", default=None)):
            child_id = child.get("ObjectIdentifier") if isinstance(child, dict) else child
            if child_id:
                self.graph.ensure_node(child_id, child.get("ObjectType", "Base") if isinstance(child, dict) else "Base")
                self.graph.add_edge(child_id, oid, "Contains")
        for link in _as_list(_ci_get(obj, "Links", "links", default=None)):
            gpo_id = link.get("GUID") if isinstance(link, dict) else None
            if gpo_id:
                self.graph.ensure_node(gpo_id, "GPO")
                self.graph.add_edge(gpo_id, oid, "GPLink")

    def _ingest_container(self, obj: dict) -> None:
        oid, props = self._common_fields(obj)
        if not oid:
            return
        name = _display_name(props, oid)
        self.graph.add_node(oid, "Container", name, props=props)
        self._ingest_aces(obj, oid)
        for child in _as_list(_ci_get(obj, "ChildObjects", "childobjects", default=None)):
            child_id = child.get("ObjectIdentifier") if isinstance(child, dict) else child
            if child_id:
                self.graph.ensure_node(child_id, child.get("ObjectType", "Base") if isinstance(child, dict) else "Base")
                self.graph.add_edge(child_id, oid, "Contains")

    # -- AD CS ------------------------------------------------------------

    def _adcs_aces(self, obj: dict):
        """Split an AD CS object's ACEs into (enroll principals, control
        principals). Control rights become graph edges (so control chains can
        reach the template); enrol/CA-admin rights are returned for the ESC
        records only."""
        enroll, control = [], []
        for ace in _as_list(_ci_get(obj, "Aces", "aces", default=None)):
            if not isinstance(ace, dict):
                continue
            right = _ci_get(ace, "RightName", "right", default=None)
            principal = _sid(_ci_get(ace, "PrincipalSID", "principalsid", default=None))
            ptype = _ci_get(ace, "PrincipalType", "principaltype", default="Base")
            ptype = ptype if isinstance(ptype, str) and ptype else "Base"
            if not isinstance(right, str) or not principal:
                continue
            if right == "Enroll":
                enroll.append((principal.upper(), ptype))
            elif right in _ADCS_CONTROL_RIGHTS:
                control.append((principal.upper(), ptype, right))
        return enroll, control

    def _ingest_certtemplate(self, obj: dict) -> None:
        oid, props = self._common_fields(obj)
        if not oid:
            return
        name = _display_name(props, oid)
        self.graph.add_node(oid, "CertTemplate", name, props=props)
        enroll, control = self._adcs_aces(obj)
        for principal, ptype, right in control:
            self.graph.ensure_node(principal, ptype)
            self.graph.add_edge(principal, oid, right)
        for principal, ptype in enroll:
            self.graph.ensure_node(principal, ptype)
        self.graph.cert_templates.append({
            "oid": oid.upper(),
            "name": name,
            "props": props,
            "enroll": enroll,
            "controllers": control,
        })

    def _ingest_enterpriseca(self, obj: dict) -> None:
        oid, props = self._common_fields(obj)
        if not oid:
            return
        name = _display_name(props, oid)
        self.graph.add_node(oid, "EnterpriseCA", name, props=props)
        enroll, control = self._adcs_aces(obj)
        for principal, ptype, right in control:
            self.graph.ensure_node(principal, ptype)
            self.graph.add_edge(principal, oid, right)
        # CA-admin rights (ManageCA/ManageCertificates/Enroll) live in
        # CARegistryData.CASecurity, not in the object DACL.
        ca_security = []
        reg = _ci_get(obj, "CARegistryData", "caregistrydata", default={}) or {}
        san_enabled = None
        if isinstance(reg, dict):
            casec = _ci_get(reg, "CASecurity", "casecurity", default={}) or {}
            for ace in _results_list(casec, "Data") or _as_list(_ci_get(casec, "Data", "data", default=None)):
                if not isinstance(ace, dict):
                    continue
                principal = _sid(_ci_get(ace, "PrincipalSID", "principalsid", default=None))
                right = _ci_get(ace, "RightName", "right", default=None)
                ptype = _ci_get(ace, "PrincipalType", "principaltype", default="Base")
                if principal and isinstance(right, str):
                    ca_security.append((principal.upper(), ptype if isinstance(ptype, str) else "Base", right))
                    if right.lower() == "enroll":
                        self.graph.ensure_node(principal, ptype if isinstance(ptype, str) else "Base")
            san = _ci_get(reg, "IsUserSpecifiesSanEnabled", "isuserspecifiessanenabled", default=None)
            if isinstance(san, dict):
                san = _ci_get(san, "Value", "value", default=None)
            san_enabled = san
        enabled_templates = []
        for t in _as_list(_ci_get(obj, "EnabledCertTemplates", "enabledcerttemplates", default=None)):
            tid = t.get("ObjectIdentifier") if isinstance(t, dict) else t
            if isinstance(tid, str):
                enabled_templates.append(tid.upper())
        self.graph.enterprise_cas.append({
            "oid": oid.upper(),
            "name": name,
            "props": props,
            "dnshostname": _ci_get(props, "dnshostname"),
            "ca_security": ca_security,
            "enabled_templates": enabled_templates,
            "san_enabled": san_enabled,
        })

    def _ingest_adcs_ca_object(self, obj: dict) -> None:
        """rootcas / aiacas / ntauthstores: tracked as nodes so their control
        ACEs are visible, but they carry no ESC template logic of their own."""
        oid, props = self._common_fields(obj)
        if not oid:
            return
        name = _display_name(props, oid)
        self.graph.add_node(oid, "ADCSCA", name, props=props)
        _, control = self._adcs_aces(obj)
        for principal, ptype, right in control:
            self.graph.ensure_node(principal, ptype)
            self.graph.add_edge(principal, oid, right)

    # -- derived edges ----------------------------------------------------

    def _postprocess_dcsync(self) -> None:
        """BloodHound derives a DCSync edge when a principal holds both
        GetChanges and GetChangesAll on the same domain object. The two
        ACE rights alone aren't independently exploitable."""
        self.graph.derive_dcsync()


def load(paths: list[str]) -> BHGraph:
    return Ingestor().ingest_many(paths)
