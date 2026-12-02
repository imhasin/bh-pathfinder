"""
Human-readable explanations for BloodHound edge (relationship) types.

Each entry gives:
  - sentence: a template describing what the edge MEANS, filled in with
    (source, target) display names.
  - abuse:    a short, concrete description of how to turn that edge into
    the next hop (the actual technique / tool), written OSCP/AD-cheatsheet
    style rather than generic ACL theory.
  - noisy:    True if exercising the edge is likely to generate a detectable
    event (account lockout, password reset, DCSync replication alert,
    4624/4648 logon spam, etc). Used by the risk-weighted pathfinder.
  - cost:     relative operational "price" of the edge, used for the
    risk-weighted shortest path. 1 = free/passive, higher = noisier or more
    steps in practice. Hop-count pathfinding ignores this; it's only used
    for the weighted alternative path.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class EdgeInfo:
    sentence: str
    abuse: str
    noisy: bool = False
    cost: int = 1


# {source} / {target} are substituted with "TYPE NAME" display strings,
# e.g. "user JDOE@CORP.LOCAL" or "computer DC01.CORP.LOCAL".
EDGE_INFO: dict[str, EdgeInfo] = {
    "MemberOf": EdgeInfo(
        sentence="{source} is a member of {target}.",
        abuse="No action needed here - this is inherited group membership. "
              "Every ACE, local-admin right, or session right granted to "
              "{target} is also usable by {source} (group nesting is "
              "transitive in AD).",
        noisy=False,
        cost=0,
    ),
    "AdminTo": EdgeInfo(
        sentence="{source} has local administrator rights on {target}.",
        abuse="RDP/PSRemote/PsExec/wmiexec onto {target} as {source} and "
              "you have SYSTEM-equivalent control: dump LSASS "
              "(nxc smb <target> -u USER -p PASS -M lsassy, or "
              "secretsdump.py -sam/-lsa) to pull cached credentials and "
              "local hashes for the next hop.",
        noisy=False,
        cost=1,
    ),
    "CanRDP": EdgeInfo(
        sentence="{source} is allowed to RDP into {target}.",
        abuse="Open an RDP session to {target} (xfreerdp/rdesktop). On its "
              "own this is just interactive access, not admin - check for "
              "a privesc edge (sessions, saved creds, AdminTo) once you're in.",
        noisy=True,
        cost=2,
    ),
    "CanPSRemote": EdgeInfo(
        sentence="{source} is allowed to connect to {target} over WinRM "
                 "(PowerShell Remoting).",
        abuse="evil-winrm/nxc winrm against {target} as {source} gets you "
              "a remote shell at {source}'s privilege level on the box.",
        noisy=True,
        cost=2,
    ),
    "ExecuteDCOM": EdgeInfo(
        sentence="{source} can execute commands on {target} via DCOM.",
        abuse="Code execution via a DCOM application object (e.g. "
              "MMC20.Application) on {target}, e.g. with Impacket's "
              "dcomexec.py.",
        noisy=True,
        cost=2,
    ),
    "SQLAdmin": EdgeInfo(
        sentence="{source} is a sysadmin on the SQL Server instance "
                 "running on {target}.",
        abuse="Connect with mssqlclient.py / sqlcmd and use "
              "xp_cmdshell (EXEC sp_configure 'xp_cmdshell',1; ...) to get "
              "command execution as the SQL service account on {target}.",
        noisy=True,
        cost=2,
    ),
    "HasSession": EdgeInfo(
        sentence="A user is (or recently was) logged on to {source}, which "
                 "gives whoever controls {source} a shot at harvesting "
                 "{target}'s credentials.",
        abuse="If you already have admin on {source}, dump its memory "
              "(nxc smb <source> -u USER -p PASS -M lsassy, or "
              "secretsdump.py) to pull {target}'s cached credentials/hash "
              "out of LSASS.",
        noisy=False,
        cost=1,
    ),
    "Owns": EdgeInfo(
        sentence="{source} owns the AD object {target}.",
        abuse="Ownership implicitly grants the right to write the DACL. "
              "Grant yourself GenericAll via a raw ACE write (e.g. "
              "owneredit.py / Set-DomainObjectOwner + Add-DomainObjectAcl, "
              "or dacledit.py), then take over {target} completely.",
        noisy=True,
        cost=2,
    ),
    "GenericAll": EdgeInfo(
        sentence="{source} has full control (GenericAll) over {target}.",
        abuse="Full control means pick whichever is fastest: if {target} "
              "is a user, reset its password (net rpc / "
              "Set-DomainUserPassword) or write a shadow credential "
              "(certipy/Whisker). If {target} is a group, add {source} as "
              "a member (net rpc group addmem). If {target} is a computer, "
              "set msDS-AllowedToActOnBehalfOfOtherIdentity for an RBCD "
              "attack (impacket rbcd.py / wrap with getST.py).",
        noisy=True,
        cost=2,
    ),
    "GenericWrite": EdgeInfo(
        sentence="{source} can write to most attributes of {target}.",
        abuse="For a user target, either write a shadow credential "
              "(certipy shadow auto) for a cert-backed logon without knowing "
              "the password, or do a targeted Kerberoast: set a fake SPN on "
              "{target} (targetedKerberoast.py, or bloodyAD set object "
              "{target} servicePrincipalName -v http/x), request and crack its "
              "ticket, then clear the SPN. For a group target, add {source} as "
              "a member. For a computer target, write RBCD "
              "(msDS-AllowedToActOnBehalfOfOtherIdentity) to impersonate "
              "any user on it.",
        noisy=True,
        cost=2,
    ),
    "WriteOwner": EdgeInfo(
        sentence="{source} can change the owner of {target}.",
        abuse="Set yourself as owner of {target} (owneredit.py/"
              "Set-DomainObjectOwner), which then lets you write its DACL "
              "and grant GenericAll to yourself.",
        noisy=True,
        cost=3,
    ),
    "WriteDacl": EdgeInfo(
        sentence="{source} can modify the security descriptor (DACL) of "
                 "{target}.",
        abuse="Write yourself a new ACE granting GenericAll on {target} "
              "(dacledit.py / Add-DomainObjectAcl), then abuse that "
              "GenericAll as usual.",
        noisy=True,
        cost=3,
    ),
    "AllExtendedRights": EdgeInfo(
        sentence="{source} holds all extended (control) rights over "
                 "{target}.",
        abuse="This bundles ForceChangePassword/DCSync-style rights "
              "depending on the object. On a user, reset the password "
              "directly. On the domain object, check for DCSync "
              "(GetChanges+GetChangesAll) separately.",
        noisy=True,
        cost=2,
    ),
    "ForceChangePassword": EdgeInfo(
        sentence="{source} can force-reset {target}'s password without "
                 "knowing the current one.",
        abuse="net rpc password \"<target>\" newP@ss123 -U DOMAIN/{source} "
              "(or Set-DomainUserPassword). Heads up: this locks out the "
              "real user and is one of the louder primitives - they'll "
              "notice when their password stops working.",
        noisy=True,
        cost=4,
    ),
    "AddMember": EdgeInfo(
        sentence="{source} can add arbitrary members to the group "
                 "{target}.",
        abuse="net rpc group addmem \"<target>\" <source> -U DOMAIN/user "
              "(or Add-DomainGroupMember). Add yourself/an owned "
              "principal and inherit everything {target} grants.",
        noisy=True,
        cost=2,
    ),
    "AddSelf": EdgeInfo(
        sentence="{source} can add itself to the group {target}.",
        abuse="Same as AddMember but {source} adds itself directly - "
              "net rpc group addmem \"<target>\" {source} "
              "-U DOMAIN/{source}.",
        noisy=True,
        cost=2,
    ),
    "AddAllowedToAct": EdgeInfo(
        sentence="{source} can configure resource-based constrained "
                 "delegation (RBCD) on {target}.",
        abuse="Add an attacker-controlled computer account to "
              "{target}'s msDS-AllowedToActOnBehalfOfOtherIdentity "
              "(impacket rbcd.py), then request a service ticket "
              "impersonating any user (getST.py) to get full admin on "
              "{target}.",
        noisy=False,
        cost=2,
    ),
    "AllowedToAct": EdgeInfo(
        sentence="{source} is already configured for resource-based "
                 "constrained delegation onto {target} - it can "
                 "impersonate any domain user there.",
        abuse="If you control {source} (or its keys), run "
              "impacket getST.py to request a service ticket as any user "
              "(including a Domain Admin) against {target}, then use that "
              "ticket (psexec.py -k -no-pass) for full admin on {target}.",
        noisy=False,
        cost=2,
    ),
    "AllowedToDelegate": EdgeInfo(
        sentence="{source} is trusted for constrained delegation to a "
                 "service on {target}.",
        abuse="If you have {source}'s TGT/hash, request a service ticket "
              "for the delegated SPN impersonating a privileged user "
              "(impacket getST.py -spn <spn> -impersonate "
              "<privileged-user>), then use it against {target}.",
        noisy=False,
        cost=3,
    ),
    "TrustedForDelegation": EdgeInfo(
        sentence="{source} is configured for unconstrained delegation.",
        abuse="Unconstrained delegation caches a TGT for every user that "
               "authenticates to {source} in its LSASS. Coerce a "
               "privileged account to connect (PetitPotam/PrinterBug/"
               "coercer) then dump {source}'s memory for that TGT.",
        noisy=True,
        cost=3,
    ),
    "ReadLAPSPassword": EdgeInfo(
        sentence="{source} can read the LAPS-managed local administrator "
                 "password of {target}.",
        abuse="nxc ldap <dc> -u USER -p PASS -M laps (or "
              "Get-LAPSComputers) to pull the cleartext local admin "
              "password for {target} and log straight in as local admin.",
        noisy=False,
        cost=1,
    ),
    "ReadGMSAPassword": EdgeInfo(
        sentence="{source} can read the managed password blob of the "
                 "group-managed service account {target}.",
        abuse="Pull the msDS-ManagedPassword attribute (nxc ldap -M "
              "gmsa, or gMSADumper.py) and derive the gMSA's NTLM hash "
              "to authenticate as {target} directly.",
        noisy=False,
        cost=1,
    ),
    "DCSync": EdgeInfo(
        sentence="{source} holds replication rights (GetChanges + "
                 "GetChangesAll) on the domain {target} - full DCSync.",
        abuse="secretsdump.py DOMAIN/{source}@<dc> -just-dc (or "
              "nxc ldap <dc> -u USER -p PASS --ndts / mimikatz "
              "lsadump::dcsync) to pull every domain password hash, "
              "including krbtgt, straight from the DC via replication.",
        noisy=True,
        cost=3,
    ),
    "GetChanges": EdgeInfo(
        sentence="{source} holds the GetChanges replication right on "
                 "{target} (half of DCSync - needs GetChangesAll too).",
        abuse="Not exploitable alone; check whether {source} also holds "
              "GetChangesAll on the same domain object to combine into "
              "full DCSync.",
        noisy=False,
        cost=1,
    ),
    "GetChangesAll": EdgeInfo(
        sentence="{source} holds the GetChangesAll replication right on "
                 "{target} (half of DCSync - needs GetChanges too).",
        abuse="Not exploitable alone; check whether {source} also holds "
              "GetChanges on the same domain object to combine into "
              "full DCSync.",
        noisy=False,
        cost=1,
    ),
    "AddKeyCredentialLink": EdgeInfo(
        sentence="{source} can write a key credential (shadow credential) "
                 "onto {target}.",
        abuse="certipy shadow auto -account <target> -u {source} -p PASS "
              "(or Whisker.exe add) to add an attacker-controlled "
              "certificate to msDS-KeyCredentialLink, then authenticate "
              "as {target} via PKINIT with no password change at all.",
        noisy=False,
        cost=1,
    ),
    "WriteSPN": EdgeInfo(
        sentence="{source} can write a Service Principal Name onto "
                 "{target}.",
        abuse="Add an SPN to {target} (targetedKerberoast.py / "
              "Set-DomainObject -Set servicePrincipalName), then request "
              "and crack/relay its Kerberos service ticket like a normal "
              "Kerberoast target.",
        noisy=False,
        cost=2,
    ),
    "WriteAccountRestrictions": EdgeInfo(
        sentence="{source} can modify account-restriction attributes on "
                 "{target}, including enabling resource-based constrained "
                 "delegation.",
        abuse="Write msDS-AllowedToActOnBehalfOfOtherIdentity on "
              "{target} (impacket rbcd.py) to set up RBCD and impersonate "
              "any user there.",
        noisy=False,
        cost=2,
    ),
    "SyncLAPSPassword": EdgeInfo(
        sentence="{source} can force a LAPS password rotation/sync and "
                 "read the result on {target}.",
        abuse="Trigger/read via nxc ldap -M laps or Get-LAPSComputers "
              "as {source} to recover {target}'s local admin password.",
        noisy=False,
        cost=1,
    ),
    "HasSIDHistory": EdgeInfo(
        sentence="{source} carries the SID history of {target}, so it "
                 "inherits {target}'s access wherever SID filtering isn't "
                 "enforced.",
        abuse="Anything {target} can do, {source} can do too (and across "
              "a trust, if SID filtering is off). No extra action - "
              "treat {source} as equivalent to {target}.",
        noisy=False,
        cost=0,
    ),
    "Contains": EdgeInfo(
        sentence="{target} is an OU/container that holds {source} in AD's "
                 "tree.",
        abuse="Structural only - a GenericWrite/GenericAll/WriteDacl on "
              "the parent container (shown separately) cascades down to "
              "every object it Contains, including {source}.",
        noisy=False,
        cost=0,
    ),
    "GPLink": EdgeInfo(
        sentence="The GPO {source} is linked to and applies settings on "
                 "{target}.",
        abuse="If you control {source} (GenericWrite/GenericAll on the "
              "GPO), edit it (e.g. with a scheduled task or immediate "
              "task payload, pyGPOAbuse.py / SharpGPOAbuse) to push code "
              "execution to every computer/user under {target}.",
        noisy=True,
        cost=4,
    ),
    "TrustedBy": EdgeInfo(
        sentence="The domain {target} trusts {source} - principals in "
                 "{source} can be granted access in {target}.",
        abuse="Depending on trust direction/SID filtering, forge an "
              "inter-realm TGT (golden/diamond ticket with the trust "
              "key) or simply authenticate as a privileged "
              "{source}-side principal that's been granted rights across "
              "the trust.",
        noisy=True,
        cost=4,
    ),
    "SameForestTrust": EdgeInfo(
        sentence="{source} and {target} are domains in the same forest "
                 "and trust each other.",
        abuse="Check for Enterprise Admins membership or cross-domain "
              "ACEs granted across the trust; a forest-root compromise "
              "generally compromises every child domain too.",
        noisy=False,
        cost=2,
    ),
    "WritePKIEnrollmentFlag": EdgeInfo(
        sentence="{source} can modify the enrollment flags (msPKI-Enrollment-Flag) "
                 "of the certificate template {target}.",
        abuse="Flip the template into an abusable state - e.g. clear "
              "PEND_ALL_REQUESTS to drop manager approval, or set "
              "NO_SECURITY_EXTENSION for an ESC9 scenario - then enrol "
              "(certipy template / certipy req).",
        noisy=True,
        cost=2,
    ),
    "WritePKINameFlag": EdgeInfo(
        sentence="{source} can modify the name flags (msPKI-Certificate-Name-Flag) "
                 "of the certificate template {target}.",
        abuse="Set ENROLLEE_SUPPLIES_SUBJECT so the template becomes ESC1-abusable "
              "(certipy template), then enrol a cert for an arbitrary UPN "
              "(certipy req -upn administrator@domain).",
        noisy=True,
        cost=2,
    ),
    "DumpSMSAPassword": EdgeInfo(
        sentence="{source} can dump the managed service account password "
                 "material cached by SCCM/MECM on {target}.",
        abuse="Use an SCCM-aware dumping technique against {target} to "
              "recover the managed account's credential material.",
        noisy=False,
        cost=2,
    ),
}

DEFAULT_EDGE = EdgeInfo(
    sentence="{source} has a {edge} relationship to {target}.",
    abuse="No specific abuse primitive is modelled for the '{edge}' edge "
          "yet - check the BloodHound CE edge reference for how to abuse it.",
    noisy=False,
    cost=2,
)


def get_edge_info(edge_type: str) -> EdgeInfo:
    return EDGE_INFO.get(edge_type, DEFAULT_EDGE)
