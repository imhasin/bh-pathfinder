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
import zipfile
from pathlib import Path

from .graphmodel import BHGraph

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
}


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
        return val.get("Results") or val.get("results") or []
    if isinstance(val, list):
        return val
    return []


def _display_name(props: dict, fallback: str) -> str:
    name = _ci_get(props, "name", default=None)
    return name or fallback


class Ingestor:
    def __init__(self) -> None:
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
        return self.graph

    # -- file plumbing ----------------------------------------------------

    def _ingest_zip(self, zpath: Path) -> None:
        # Nothing is extracted to disk (no zip-slip); members are parsed in
        # memory, so the uncompressed size is capped to stop a zip bomb from
        # exhausting RAM. zipfile never reads past a member's declared size.
        total = 0
        with zipfile.ZipFile(zpath) as zf:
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
                with zf.open(info) as fh:
                    try:
                        payload = json.load(fh)
                    except json.JSONDecodeError:
                        continue
                    self._ingest_payload(payload, name)

    def _ingest_json_file(self, jpath: Path) -> None:
        if jpath.stat().st_size > MAX_JSON_BYTES:
            print(f"[!] skipping {jpath}: larger than {MAX_JSON_BYTES} bytes (raise with {_MAX_ENV})",
                  file=sys.stderr)
            return
        try:
            payload = json.loads(jpath.read_text(encoding="utf-8", errors="replace"))
        except json.JSONDecodeError:
            return
        self._ingest_payload(payload, jpath.name)

    def _ingest_payload(self, payload: dict, filename: str) -> None:
        if not isinstance(payload, dict):
            return
        data = _ci_get(payload, "data", default=None)
        meta = _ci_get(payload, "meta", default={}) or {}
        obj_type = (_ci_get(meta, "type", default="") or "").lower()
        if data is None:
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
        }
        handler = dispatch.get(obj_type)
        if not handler:
            return
        for obj in data:
            if isinstance(obj, dict):
                handler(obj)

    @staticmethod
    def _guess_type_from_filename(filename: str) -> str:
        name = filename.lower()
        for t in ("users", "computers", "groups", "domains", "gpos", "ous", "containers"):
            if t in name:
                return t
        return ""

    # -- per-object-type handlers ----------------------------------------

    def _common_fields(self, obj: dict):
        oid = _ci_get(obj, "ObjectIdentifier", "objectid", default=None)
        props = _ci_get(obj, "Properties", "properties", default={}) or {}
        return oid, props

    def _ingest_aces(self, obj: dict, target_oid: str) -> None:
        aces = _ci_get(obj, "Aces", "aces", default=[]) or []
        for ace in aces:
            right = _ci_get(ace, "RightName", "right", default=None)
            if not right or right not in ACE_RIGHTS_OF_INTEREST:
                continue
            principal = _ci_get(ace, "PrincipalSID", "principalsid", default=None)
            ptype = _ci_get(ace, "PrincipalType", "principaltype", default="Base")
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

        primary_group = _ci_get(obj, "PrimaryGroupSID", "primarygroupsid", default=None)
        if primary_group:
            self.graph.add_edge(oid, primary_group, "MemberOf")
            self.graph.g.nodes[oid.upper()]["primarygroup"] = primary_group.upper()

        for spn_target in _ci_get(obj, "AllowedToDelegate", "allowedtodelegate", default=[]) or []:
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

        primary_group = _ci_get(obj, "PrimaryGroupSID", "primarygroupsid", default=None)
        if primary_group:
            self.graph.add_edge(oid, primary_group, "MemberOf")
            self.graph.g.nodes[oid.upper()]["primarygroup"] = primary_group.upper()

        for spn_target in _ci_get(obj, "AllowedToDelegate", "allowedtodelegate", default=[]) or []:
            target_id = spn_target.get("ObjectIdentifier") if isinstance(spn_target, dict) else None
            if target_id:
                self.graph.add_edge(oid, target_id, "AllowedToDelegate")

        for entry in _results_list(obj, "LocalAdmins"):
            principal = entry.get("ObjectIdentifier") if isinstance(entry, dict) else entry
            ptype = entry.get("ObjectType", "Base") if isinstance(entry, dict) else "Base"
            if principal:
                self.graph.ensure_node(principal, ptype)
                self.graph.add_edge(principal, oid, "AdminTo")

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

        for member in _ci_get(obj, "Members", "members", default=[]) or []:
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

        for trust in _ci_get(obj, "Trusts", "trusts", default=[]) or []:
            target = trust.get("TargetDomainSid") if isinstance(trust, dict) else None
            if target:
                self.graph.ensure_node(target, "Domain")
                self.graph.add_edge(oid, target, "TrustedBy")
        # keep the raw trust attributes (direction/type/SID filtering) for the audit
        self.graph.g.nodes[oid.upper()]["trusts"] = [
            t for t in (_ci_get(obj, "Trusts", "trusts", default=[]) or []) if isinstance(t, dict)
        ]
        for link in _ci_get(obj, "Links", "links", default=[]) or []:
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
        for child in _ci_get(obj, "ChildObjects", "childobjects", default=[]) or []:
            child_id = child.get("ObjectIdentifier") if isinstance(child, dict) else child
            if child_id:
                self.graph.ensure_node(child_id, child.get("ObjectType", "Base") if isinstance(child, dict) else "Base")
                self.graph.add_edge(child_id, oid, "Contains")
        for link in _ci_get(obj, "Links", "links", default=[]) or []:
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
        for child in _ci_get(obj, "ChildObjects", "childobjects", default=[]) or []:
            child_id = child.get("ObjectIdentifier") if isinstance(child, dict) else child
            if child_id:
                self.graph.ensure_node(child_id, child.get("ObjectType", "Base") if isinstance(child, dict) else "Base")
                self.graph.add_edge(child_id, oid, "Contains")

    # -- derived edges ----------------------------------------------------

    def _postprocess_dcsync(self) -> None:
        """BloodHound derives a DCSync edge when a principal holds both
        GetChanges and GetChangesAll on the same domain object. The two
        ACE rights alone aren't independently exploitable."""
        g = self.graph.g
        by_target: dict[str, dict[str, set[str]]] = {}
        for u, v, k, data in list(g.edges(keys=True, data=True)):
            if k in ("GetChanges", "GetChangesAll"):
                by_target.setdefault(v, {}).setdefault(u, set()).add(k)
        for target, principals in by_target.items():
            for principal, rights in principals.items():
                if {"GetChanges", "GetChangesAll"} <= rights:
                    self.graph.add_edge(principal, target, "DCSync")


def load(paths: list[str]) -> BHGraph:
    return Ingestor().ingest_many(paths)
