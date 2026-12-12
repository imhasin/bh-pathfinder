#!/usr/bin/env python3
"""
Build a small, self-contained synthetic BloodHound CE dataset (the same
JSON shape bloodhound-python / SharpHound CE / `nxc ldap -M bloodhound`
produce) and zip it, purely for testing bh-pathfinder without a real AD lab.

Scenario baked in on purpose, to exercise every feature:

  jdoe (owned, low-priv user)
    --MemberOf--> HELPDESK (group)
    --GenericAll--> IT SUPPORT (group)   [HELPDESK has GenericAll on IT SUPPORT]
    --AdminTo--> WS02 (computer)          [IT SUPPORT is local admin on WS02]
    --HasSession--> admin_alice (user)    [WS02 has alice's session cached]
    --MemberOf--> DOMAIN ADMINS (group)   [alice is a Domain Admin]

  => 5-hop path to Domain Admins from the owned foothold jdoe.

  IT SUPPORT also has GetChanges+GetChangesAll directly on the domain
  object (-> derived DCSync edge) without being an obvious Tier-0 group -
  a "quick win" that's easy to miss by eye, plus a second high-value
  target (DCSync-equivalent to the domain) reachable from the same hop
  the main path already passes through.

  svc_sql: Kerberoastable (hasspn) AND admincount -> critical quick win.
  asrep_user: AS-REP roastable (dontreqpreauth) -> quick win.
  WS03: unconstrained delegation, not a DC -> quick win.
  DOMAIN USERS holds GenericWrite on the FINANCE OU -> broad-group quick win.
"""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

DOMAIN_SID = "S-1-5-21-1111111111-2222222222-3333333333"


def sid(rid_or_suffix) -> str:
    return f"{DOMAIN_SID}-{rid_or_suffix}"


def main() -> None:
    out_dir = Path(__file__).parent / "sample_data"
    out_dir.mkdir(parents=True, exist_ok=True)

    domains = {
        "data": [{
            "ObjectIdentifier": DOMAIN_SID,
            "Properties": {"name": "CORP.LOCAL", "domain": "CORP.LOCAL", "highvalue": True},
            "Aces": [
                {"PrincipalSID": sid("1500"), "PrincipalType": "Group", "RightName": "GetChanges", "IsInherited": False},
                {"PrincipalSID": sid("1500"), "PrincipalType": "Group", "RightName": "GetChangesAll", "IsInherited": False},
            ],
            "Trusts": [],
        }],
        "meta": {"type": "domains", "count": 1, "version": 6},
    }

    groups = {
        "data": [
            {
                "ObjectIdentifier": sid("512"),
                "Properties": {"name": "DOMAIN ADMINS@CORP.LOCAL", "highvalue": True, "admincount": True},
                "Members": [{"ObjectIdentifier": sid("1601"), "ObjectType": "User"}],
                "Aces": [],
            },
            {
                "ObjectIdentifier": sid("1500"),
                "Properties": {"name": "IT SUPPORT@CORP.LOCAL", "highvalue": False, "admincount": False},
                "Members": [],
                "Aces": [],
            },
            {
                "ObjectIdentifier": sid("1501"),
                "Properties": {"name": "HELPDESK@CORP.LOCAL", "highvalue": False, "admincount": False},
                "Members": [{"ObjectIdentifier": sid("1600"), "ObjectType": "User"}],
                "Aces": [],
            },
            {
                # Note: *targeted by* HELPDESK's GenericAll; the ACE lives
                # on this group's own Aces block (ACEs are stored on the
                # target object in BloodHound's schema).
                "ObjectIdentifier": sid("1500"),
                "Properties": {"name": "IT SUPPORT@CORP.LOCAL"},
                "Members": [],
                "Aces": [
                    {"PrincipalSID": sid("1501"), "PrincipalType": "Group", "RightName": "GenericAll", "IsInherited": False},
                ],
            },
            {
                "ObjectIdentifier": sid("513"),
                "Properties": {"name": "DOMAIN USERS@CORP.LOCAL", "highvalue": False, "admincount": False},
                "Members": [
                    {"ObjectIdentifier": sid("1600"), "ObjectType": "User"},
                    {"ObjectIdentifier": sid("1601"), "ObjectType": "User"},
                    {"ObjectIdentifier": sid("1602"), "ObjectType": "User"},
                    {"ObjectIdentifier": sid("1603"), "ObjectType": "User"},
                ],
                "Aces": [],
            },
        ],
        "meta": {"type": "groups", "count": 5, "version": 6},
    }

    users = {
        "data": [
            {
                "ObjectIdentifier": sid("1600"),
                "Properties": {
                    "name": "JDOE@CORP.LOCAL", "enabled": True, "admincount": False,
                    "hasspn": False, "dontreqpreauth": False,
                },
                "PrimaryGroupSID": sid("513"),
                "Aces": [],
            },
            {
                "ObjectIdentifier": sid("1601"),
                "Properties": {
                    "name": "ADMIN_ALICE@CORP.LOCAL", "enabled": True, "admincount": True,
                    "hasspn": False, "dontreqpreauth": False,
                },
                "PrimaryGroupSID": sid("513"),
                "Aces": [],
            },
            {
                "ObjectIdentifier": sid("1602"),
                "Properties": {
                    "name": "SVC_SQL@CORP.LOCAL", "enabled": True, "admincount": True,
                    "hasspn": True, "dontreqpreauth": False,
                    "serviceprincipalnames": ["MSSQLSvc/db01.corp.local:1433"],
                },
                "PrimaryGroupSID": sid("513"),
                "Aces": [],
            },
            {
                "ObjectIdentifier": sid("1603"),
                "Properties": {
                    "name": "ASREP_USER@CORP.LOCAL", "enabled": True, "admincount": False,
                    "hasspn": False, "dontreqpreauth": True,
                },
                "PrimaryGroupSID": sid("513"),
                "Aces": [],
            },
        ],
        "meta": {"type": "users", "count": 4, "version": 6},
    }

    computers = {
        "data": [
            {
                "ObjectIdentifier": sid("2000"),
                "Properties": {"name": "WS02.CORP.LOCAL", "enabled": True, "isdc": False,
                                "unconstraineddelegation": False, "haslaps": True},
                "LocalAdmins": {"Results": [{"ObjectIdentifier": sid("1500"), "ObjectType": "Group"}]},
                "Sessions": {"Results": [{"ComputerSID": sid("2000"), "UserSID": sid("1601")}]},
                "Aces": [],
            },
            {
                "ObjectIdentifier": sid("2001"),
                "Properties": {"name": "WS03.CORP.LOCAL", "enabled": True, "isdc": False,
                                "unconstraineddelegation": True, "haslaps": False},
                "Aces": [],
            },
            {
                "ObjectIdentifier": sid("2002"),
                "Properties": {"name": "DC01.CORP.LOCAL", "enabled": True, "isdc": True,
                                "unconstraineddelegation": False, "haslaps": False},
                "Aces": [],
            },
        ],
        "meta": {"type": "computers", "count": 3, "version": 6},
    }

    ous = {
        "data": [
            {
                "ObjectIdentifier": sid("3000"),
                "Properties": {"name": "FINANCE@CORP.LOCAL"},
                "ChildObjects": [],
                "Aces": [
                    {"PrincipalSID": sid("513"), "PrincipalType": "Group", "RightName": "GenericWrite", "IsInherited": False},
                ],
            },
        ],
        "meta": {"type": "ous", "count": 1, "version": 6},
    }

    gpos = {"data": [], "meta": {"type": "gpos", "count": 0, "version": 6}}
    containers = {"data": [], "meta": {"type": "containers", "count": 0, "version": 6}}

    files = {
        "20260101000000_domains.json": domains,
        "20260101000000_groups.json": groups,
        "20260101000000_users.json": users,
        "20260101000000_computers.json": computers,
        "20260101000000_ous.json": ous,
        "20260101000000_gpos.json": gpos,
        "20260101000000_containers.json": containers,
    }

    for name, payload in files.items():
        (out_dir / name).write_text(json.dumps(payload, indent=2))

    zip_path = out_dir.parent / "corp_local_sample.zip"
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for name in files:
            zf.write(out_dir / name, arcname=name)

    print(f"Wrote loose JSON to {out_dir}")
    print(f"Wrote zip to {zip_path}")


if __name__ == "__main__":
    main()
