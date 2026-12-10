"""Tenant default posture, directory settings, and Administrative Units checks.

All three checks operate purely on Member-readable Graph data already collected
into SQLite (TenantDetails, AuthorizationPolicys, DirectorySettings,
AdministrativeUnits, lnk_au_member_*, RoleAssignments, EligibleRoleAssignments).
"""
from __future__ import annotations

import datetime
from collections import defaultdict

from ..findings import is_privileged, make_finding, severity_rank
from ..graph import json_list, json_safe_value
from ..roles import (
    _directory_role_disabled, _pim_role_def_name, _role_def_disabled,
    is_pim_directory_assignment, role_scope_ids,
)
from ..util import parse_datetime
from .groups import classify_dynamic_rule


# ---------------------------------------------------------------------------
# Tenant Default Posture & Member Capabilities (Item 2)
# ---------------------------------------------------------------------------

GUEST_ROLE_LABELS = {
    "a0b1b346-4d3e-4e8b-98f8-753987be4970": ("Same as member (unrestricted)", "Medium"),
    "10dae51f-b6af-4016-8d66-8c2a99b929b3": ("Limited access (default)", "Info"),
    "2af84b1e-32c8-42b7-82bc-daa82404023b": ("Restricted access (most restrictive)", "Info"),
}

ALLOW_INVITES_LABELS = {
    "everyone": ("Everyone (incl. guests)", "Medium",
                 "allowInvitesFrom = everyone",
                 "Any member or external guest can invite additional external guests into the tenant."),
    "adminsguestinvitersandallmembers": ("Admins, inviters & members", "Low",
                                         "allowInvitesFrom = adminsGuestInvitersAndAllMembers",
                                         "Any standard member user can invite external guests into the tenant."),
    "adminsandguestinviters": ("Admins & guest inviters", "Info",
                               "allowInvitesFrom = adminsAndGuestInviters",
                               "Guest invitations are restricted to administrators and Guest Inviters."),
    "none": ("Disabled", "Info",
             "allowInvitesFrom = none",
             "External guest invitations are disabled tenant-wide."),
}

# Well-known servicePlanId GUIDs and service names from /organization assignedPlans
PLAN_CAPABILITY_BY_ID = {
    "eec0eb4f-6444-4f95-aba0-50c24d67f998": "Entra ID P2",
    "41781fb2-bc02-4b7c-bd55-b576c07bb09d": "Entra ID P1",
    "c1ec4a95-1f05-45b3-a911-aa3fa01094f5": "Microsoft Intune",
    "0a4983bb-d3e5-4a09-95d8-b2d0127b3df5": "Microsoft Intune",
    "871d91ec-ec1a-452b-a83f-bd76c7d770ef": "Defender for Endpoint",
    "2f2272f5-d21f-448f-9285-989f5c8e35b2": "Defender for Endpoint",
    "14ab5db5-e6c4-4b20-b4bc-13e36fd2227f": "Defender for Identity",
    "e212cbc7-0961-4c40-9825-01117710dcb1": "Defender for Office 365",
    "8e0c0a52-6a6c-4d40-8370-dd62790dcd70": "Defender for Office 365",
    "932ad362-64a8-4783-9106-97849a1a30b9": "Defender for Cloud Apps",
    "c7699d2e-19aa-44de-8edf-1736da088ca1": "Microsoft Purview",
    "5136a095-5cf0-4aff-bec3-e84448b38ea5": "Microsoft Purview",
    "199a5c09-e0ca-4e37-8f7c-b05d533e1ea2": "Microsoft Purview",
    "efb87545-963c-4e0d-99df-69c6916d9eb0": "Exchange Online",
    "5dbe027f-2339-4123-9542-606e4d348a72": "SharePoint Online",
    "57ff2da0-773e-42df-b2af-ffb7a2317929": "Microsoft Teams",
}

PLAN_CAPABILITY_BY_SERVICE = (
    ("aad_premium_p2", "Entra ID P2"),
    ("aad_premium", "Entra ID P1"),
    ("intune", "Microsoft Intune"),
    ("windowsdefenderatp", "Defender for Endpoint"),
    ("microsoftdefenderatp", "Defender for Endpoint"),
    ("mde", "Defender for Endpoint"),
    ("microsoftazureatp", "Defender for Identity"),
    ("ata", "Defender for Identity"),
    ("atp_enterprise", "Defender for Office 365"),
    ("threat_intelligence", "Defender for Office 365"),
    ("adallom", "Defender for Cloud Apps"),
    ("mcas", "Defender for Cloud Apps"),
    ("informationprotection", "Microsoft Purview"),
    ("rmsonline", "Microsoft Purview"),
    ("purview", "Microsoft Purview"),
    ("mip_", "Microsoft Purview"),
    ("equivio", "Microsoft Purview"),
    ("lockbox", "Microsoft Purview"),
    ("exchange", "Exchange Online"),
    ("sharepoint", "SharePoint Online"),
    ("teamspace", "Microsoft Teams"),
    ("microsoftcommunicationsonline", "Microsoft Teams"),
    ("powerbi", "Power BI"),
    ("powerapps", "Power Platform"),
)

CAPABILITY_ORDER = [
    "Entra ID P2", "Entra ID P1", "Microsoft Intune",
    "Defender for Endpoint", "Defender for Identity",
    "Defender for Office 365", "Defender for Cloud Apps",
    "Microsoft Purview", "Exchange Online", "SharePoint Online",
    "Microsoft Teams", "Power BI", "Power Platform",
]


def _as_bool_opt(value):
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    low = str(value).strip().lower()
    if low in ("true", "1", "yes", "on"):
        return True
    if low in ("false", "0", "no", "off"):
        return False
    return None


def _detect_capabilities(tenant):
    """Derive enabled tenant product/license capabilities from assignedPlans."""
    plans = [p for p in json_list((tenant or {}).get("assigned_plans"))
             if isinstance(p, dict)]
    if not plans:
        plans = [p for p in json_list((tenant or {}).get("provisioned_plans"))
                 if isinstance(p, dict)]
    found = set()
    raw_services = set()
    for plan in plans:
        status = str(plan.get("capabilityStatus") or "").strip().lower()
        if status and status not in ("enabled", "warning", "success"):
            continue
        pid = str(plan.get("servicePlanId") or "").strip().lower()
        service = str(plan.get("service") or "").strip()
        if service:
            raw_services.add(service)
        if pid in PLAN_CAPABILITY_BY_ID:
            found.add(PLAN_CAPABILITY_BY_ID[pid])
        svc_low = service.lower()
        for token, label in PLAN_CAPABILITY_BY_SERVICE:
            if token == svc_low or (len(token) > 3 and token in svc_low):
                found.add(label)
                break
    ordered = [c for c in CAPABILITY_ORDER if c in found]
    ordered += sorted(found - set(ordered))
    return ordered, sorted(raw_services)


def _consent_policies(policy_rec, default_perms):
    """Extract default user consent policy IDs from top-level or nested field."""
    raw = policy_rec.get("permissionGrantPolicyIdsAssignedToDefaultUserRole")
    items = [str(x).strip() for x in json_list(raw) if str(x).strip()]
    if not items and isinstance(default_perms, dict):
        nested = default_perms.get("permissionGrantPoliciesAssigned")
        if isinstance(nested, list):
            items = [str(x).strip() for x in nested if str(x).strip()]
        elif isinstance(nested, str) and nested.strip():
            items = [nested.strip()]
    return items


def check_tenant_posture(ctx):
    """Tenant default permissions, member capabilities, guest posture,
    licensing capabilities (assignedPlans), and on-prem sync staleness."""
    graph = ctx["graph"]
    tenant = graph.get("tenant") or {}
    authz_map = graph.get("authorization_policy") or {}
    policy_rec = (authz_map.get("authorizationPolicy")
                  or (next(iter(authz_map.values())) if authz_map else None))

    findings = []
    meta = {
        "capabilities": [],
        "raw_services": [],
        "has_authz": bool(policy_rec),
        "sync_enabled": _as_bool_opt(tenant.get("dir_sync_enabled")),
        "last_sync": str(tenant.get("last_dir_sync_time") or ""),
        "sync_age_label": "",
        "sync_stale": False,
        "highlights": [],
    }

    def emit(key, setting, area, severity, value_label, summary, detail,
             source, raw=None):
        f = make_finding(
            check_id="tenant_posture", category="tenant", severity=severity,
            title=f"{setting}: {value_label}",
            evidence=summary,
            remediation="",
            primary_id=f"posture:{key}",
            object_ids={},
            target={"type": "Tenant setting", "name": setting, "id": key},
        )
        f["posture_setting"] = setting
        f["posture_area"] = area
        f["posture_value"] = value_label
        f["posture_detail"] = summary
        f["posture_notes"] = detail
        f["posture_source"] = source
        f["posture_raw"] = raw if raw is not None else {}
        findings.append(f)

    if isinstance(policy_rec, dict):
        raw_perms = json_safe_value(policy_rec.get("defaultUserRolePermissions"))
        perms = raw_perms if isinstance(raw_perms, dict) else {}

        # 1. Default user role permissions
        perm_specs = [
            (
                "allowedToCreateApps",
                "App registration",
                "Member permissions",
                "Medium",
                "Any member can register applications",
                "Restricted to admins / App Developers",
                "Any standard member can create Entra app registrations (enables consent/phishing apps and credential staging).",
                "Standard members cannot register applications.",
            ),
            (
                "allowedToCreateSecurityGroups",
                "Security group creation",
                "Member permissions",
                "Low",
                "Any member can create security groups",
                "Restricted to admins",
                "Any standard member can create security groups and becomes owner of those groups.",
                "Standard members cannot create security groups.",
            ),
            (
                "allowedToCreateTenants",
                "Tenant creation",
                "Member permissions",
                "Low",
                "Any member can create Entra tenants",
                "Blocked for standard members",
                "Any standard member can create new standalone Entra ID tenants (shadow IT / data boundary risk).",
                "Tenant creation by standard members is blocked.",
            ),
            (
                "allowedToReadBitlockerKeysForOwnedDevice",
                "BitLocker key self-read",
                "Member permissions",
                "Low",
                "Users can read keys for owned devices",
                "Self-service key read disabled",
                "Users can retrieve BitLocker recovery keys for devices they own via Graph or My Account.",
                "Self-service BitLocker key retrieval is disabled.",
            ),
            (
                "allowedToReadOtherUsers",
                "Directory user read",
                "Member permissions",
                "Info",
                "Members can enumerate directory users",
                "Member directory read restricted",
                "Standard members can enumerate directory users and properties via Microsoft Graph (Entra default).",
                "Standard member directory read is restricted.",
            ),
        ]
        for field, label, area, enabled_sev, t_short, f_short, t_long, f_long in perm_specs:
            val = _as_bool_opt(perms.get(field))
            if val is None:
                continue
            sev = enabled_sev if val else "Info"
            emit(
                field, label, area, sev,
                "Allowed" if val else "Restricted",
                t_short if val else f_short,
                t_long if val else f_long,
                "AuthorizationPolicy",
                {field: val},
            )
            if val and enabled_sev in ("High", "Medium"):
                meta["highlights"].append(f"{label}: Allowed")

        # 2. User consent policies (illicit consent grant surface)
        consent_ids = _consent_policies(policy_rec, perms)
        consent_lower = [c.lower() for c in consent_ids]
        if any("microsoft-user-default-legacy" in c for c in consent_lower):
            c_sev = "High"
            c_val = "Unrestricted (legacy)"
            c_short = "microsoft-user-default-legacy"
            c_det = ("Any standard user can consent to unverified third-party apps for non-admin scopes "
                     "(illicit consent grant / OAuth phishing risk).")
            meta["highlights"].append("User consent: Unrestricted")
        elif any("microsoft-user-default-low" in c for c in consent_lower):
            c_sev = "Medium"
            c_val = "Low-impact (verified)"
            c_short = "microsoft-user-default-low"
            c_det = ("Standard users can consent to low-impact permissions for apps from verified publishers.")
        elif consent_ids:
            c_sev = "Low"
            c_val = "Custom policy"
            c_short = " \u00b7 ".join(c.split(".")[-1] for c in consent_ids)
            c_det = f"Custom/scoped user consent policies assigned: {', '.join(consent_ids)}."
        else:
            c_sev = "Info"
            c_val = "Admin consent required"
            c_short = "No self-service consent policy"
            c_det = "No self-service user consent policy is assigned; users must request admin approval."
        emit(
            "userConsentPolicy",
            "User app consent",
            "App consent",
            c_sev,
            c_val,
            c_short,
            c_det,
            "AuthorizationPolicy",
            {"permissionGrantPolicyIdsAssignedToDefaultUserRole": consent_ids},
        )

        # 3. Guest invitation & access posture
        invites_raw = str(policy_rec.get("allowInvitesFrom") or "").strip()
        if invites_raw:
            inv_label, inv_sev, inv_short, inv_det = ALLOW_INVITES_LABELS.get(
                invites_raw.lower(),
                (invites_raw, "Info", f"allowInvitesFrom = {invites_raw}", f"allowInvitesFrom={invites_raw}"))
            emit(
                "allowInvitesFrom",
                "Guest invitations",
                "Guest access",
                inv_sev,
                inv_label,
                inv_short,
                inv_det,
                "AuthorizationPolicy",
                {"allowInvitesFrom": invites_raw},
            )
            if inv_sev in ("High", "Medium"):
                meta["highlights"].append(f"Guest invites: {inv_label}")

        guest_role_id = str(policy_rec.get("guestUserRoleId") or "").strip().lower()
        if guest_role_id:
            g_label, g_sev = GUEST_ROLE_LABELS.get(
                guest_role_id, (guest_role_id, "Info"))
            g_short = ("Same read scope as members" if g_sev == "Medium"
                       else g_label)
            g_det = ("External guests have the same directory read permissions as internal members."
                     if g_sev == "Medium"
                     else f"Guest directory visibility level: {g_label}.")
            emit(
                "guestUserRoleId",
                "Guest access level",
                "Guest access",
                g_sev,
                g_label,
                g_short,
                g_det,
                "AuthorizationPolicy",
                {"guestUserRoleId": guest_role_id},
            )
            if g_sev in ("High", "Medium"):
                meta["highlights"].append(f"Guest access: {g_label}")

        # 4. Self-service signup / viral join & MSOL PowerShell
        email_join = _as_bool_opt(
            policy_rec.get("allowEmailVerifiedUsersToJoinOrganization"))
        if email_join is not None:
            emit(
                "allowEmailVerifiedUsersToJoinOrganization",
                "Email-verified self-join",
                "Guest access",
                "Medium" if email_join else "Info",
                "Allowed" if email_join else "Blocked",
                "Viral domain signup enabled" if email_join else "Viral domain signup blocked",
                ("Users who verify a domain email address can join the organization via viral self-service signup."
                 if email_join else "Email-verified self-service join is disabled."),
                "AuthorizationPolicy",
                {"allowEmailVerifiedUsersToJoinOrganization": email_join},
            )
            if email_join:
                meta["highlights"].append("Email-verified join: Allowed")

        email_sub = _as_bool_opt(
            policy_rec.get("allowedToSignUpEmailBasedSubscriptions"))
        if email_sub is not None:
            emit(
                "allowedToSignUpEmailBasedSubscriptions",
                "Ad-hoc subscriptions",
                "Member permissions",
                "Low" if email_sub else "Info",
                "Allowed" if email_sub else "Blocked",
                "Self-service trial signups allowed" if email_sub else "Self-service trial signups blocked",
                ("Users can sign up for self-service email-based Microsoft subscriptions."
                 if email_sub else "Self-service email-based subscriptions are disabled."),
                "AuthorizationPolicy",
                {"allowedToSignUpEmailBasedSubscriptions": email_sub},
            )

        block_msol = _as_bool_opt(policy_rec.get("blockMsolPowerShell"))
        if block_msol is not None:
            emit(
                "blockMsolPowerShell",
                "Legacy MSOL PowerShell",
                "Hardening",
                "Info" if block_msol else "Low",
                "Blocked" if block_msol else "Not blocked",
                "blockMsolPowerShell = true" if block_msol else "blockMsolPowerShell = false",
                ("Non-admin access to legacy MSOnline PowerShell is explicitly blocked."
                 if block_msol else "blockMsolPowerShell is false; legacy MSOL PowerShell access is not restricted by policy."),
                "AuthorizationPolicy",
                {"blockMsolPowerShell": block_msol},
            )

        sspr = _as_bool_opt(policy_rec.get("allowedToUseSSPR"))
        if sspr is not None:
            emit(
                "allowedToUseSSPR",
                "Self-service password reset",
                "Hardening",
                "Info",
                "Enabled" if sspr else "Disabled",
                "allowedToUseSSPR = true" if sspr else "allowedToUseSSPR = false",
                ("Users are permitted to use Entra self-service password reset."
                 if sspr else "Self-service password reset is disabled in authorizationPolicy."),
                "AuthorizationPolicy",
                {"allowedToUseSSPR": sspr},
            )

    # 5. Tenant capabilities from assignedPlans (/organization)
    capabilities, raw_services = _detect_capabilities(tenant)
    meta["capabilities"] = capabilities
    meta["raw_services"] = raw_services
    if capabilities:
        has_p2 = "Entra ID P2" in capabilities
        has_p1 = "Entra ID P1" in capabilities or has_p2
        cap_short = " \u00b7 ".join(capabilities)
        if not has_p1:
            cap_sev = "Low"
            cap_det = f"{', '.join(capabilities)} (no Entra ID P1/P2 license detected — Conditional Access & PIM may be unavailable)."
        else:
            cap_sev = "Info"
            cap_det = ", ".join(capabilities)
        emit(
            "assignedPlans",
            "Licensed capabilities",
            "Licensing",
            cap_sev,
            f"{len(capabilities)} detected",
            cap_short,
            cap_det,
            "TenantDetails",
            {"capabilities": capabilities, "services": raw_services},
        )

    # 6. On-premises directory sync staleness
    sync_enabled = meta["sync_enabled"]
    last_sync_raw = tenant.get("last_dir_sync_time")
    last_sync_dt = parse_datetime(last_sync_raw)
    if sync_enabled or last_sync_dt:
        if last_sync_dt is not None:
            if last_sync_dt.tzinfo is None:
                last_sync_dt = last_sync_dt.replace(tzinfo=datetime.timezone.utc)
            now = datetime.datetime.now(datetime.timezone.utc)
            age_hours = max(0.0, (now - last_sync_dt).total_seconds() / 3600.0)
            age_days = age_hours / 24.0
            ts_str = last_sync_dt.strftime("%Y-%m-%d %H:%M UTC")
            if age_days >= 7:
                sync_sev = "Medium"
                age_label = f"{int(age_days)}d ago"
                sync_detail = f"Last directory sync was {ts_str} ({age_label}) — verify sync health or database snapshot age."
                meta["sync_stale"] = True
            elif age_hours >= 24:
                sync_sev = "Low"
                age_label = f"{int(age_days)}d {int(age_hours % 24)}h ago"
                sync_detail = f"Last directory sync was {ts_str} ({age_label})."
                meta["sync_stale"] = True
            else:
                sync_sev = "Info"
                age_label = f"{int(age_hours)}h ago" if age_hours >= 1 else "<1h ago"
                sync_detail = f"Last directory sync was {ts_str} ({age_label})."
            meta["sync_age_label"] = f"{ts_str} ({age_label})"
            emit(
                "onPremisesLastSync",
                "On-prem sync freshness",
                "Hybrid sync",
                sync_sev,
                age_label,
                ts_str,
                sync_detail,
                "TenantDetails",
                {"dirSyncEnabled": sync_enabled, "companyLastDirSyncTime": str(last_sync_raw or "")},
            )
        else:
            emit(
                "onPremisesLastSync",
                "On-prem sync freshness",
                "Hybrid sync",
                "Low",
                "Timestamp missing",
                "dirSyncEnabled = true",
                "Directory sync is enabled on the tenant, but no lastDirSyncTime timestamp was recorded.",
                "TenantDetails",
                {"dirSyncEnabled": sync_enabled},
            )

    ctx["tenant_posture_meta"] = meta
    findings.sort(key=lambda f: (severity_rank(f["severity"]),
                                 (f.get("posture_area") or "").lower(),
                                 (f.get("posture_setting") or "").lower()))
    return findings


# ---------------------------------------------------------------------------
# Directory & Group Settings (Item 3)
# ---------------------------------------------------------------------------

DIR_SETTING_TEMPLATES = {
    "62375ab9-6b52-47ed-826b-58e47e0e304b": "Group.Unified",
    "08d542b9-071f-4e16-94b0-74abb372e3d9": "Group.Unified.Guest",
    "dffd5d46-495d-40a9-8e21-954ff55e198a": "Consent Policy Settings",
    "5cf42378-d67d-4f36-ba46-e8b86229381d": "Password Rule Settings",
    "a0b1b346-4d3e-4e8b-98f8-753987be4970": "Application",
    "51076b75-d64f-4484-8f3b-8e28c3b8e801": "Custom Blocked Words",
}


def _parse_dir_setting_values(raw):
    """Parse DirectorySettings.values into an ordered {name: value} dict."""
    parsed = json_safe_value(raw)
    out = {}
    if isinstance(parsed, list):
        for item in parsed:
            if isinstance(item, dict) and item.get("name"):
                out[str(item["name"])] = item.get("value")
    elif isinstance(parsed, dict):
        for k, v in parsed.items():
            out[str(k)] = v
    return out


def check_directory_settings(ctx):
    """Structured posture findings from DirectorySettings (/settings / /groupSettings)."""
    graph = ctx["graph"]
    settings_map = graph.get("directory_settings") or {}
    if not settings_map:
        return []

    def resolve_group(gid):
        gid = str(gid or "").strip()
        if not gid:
            return ""
        rec = (graph.get("group") or {}).get(gid)
        return (rec.get("displayName") or gid) if rec else gid

    findings = []
    for sid, rec in sorted(settings_map.items()):
        template_id = str(rec.get("templateId") or "").strip()
        tpl_low = template_id.lower()
        name = (rec.get("displayName")
                or DIR_SETTING_TEMPLATES.get(tpl_low)
                or sid)
        values = _parse_dir_setting_values(rec.get("values"))
        vals_ci = {k.lower(): (k, v) for k, v in values.items()}

        def get_val(key):
            hit = vals_ci.get(key.lower())
            return hit[1] if hit else None

        severity = "Info"
        notes = []
        highlights = []

        def bump(sev):
            nonlocal severity
            if severity_rank(sev) < severity_rank(severity):
                severity = sev

        if tpl_low == "62375ab9-6b52-47ed-826b-58e47e0e304b" or name == "Group.Unified":
            enable_create = _as_bool_opt(get_val("EnableGroupCreation"))
            allowed_grp = str(get_val("GroupCreationAllowedGroupId") or "").strip()
            guests_owner = _as_bool_opt(get_val("AllowGuestsToBeGroupOwner"))
            add_guests = _as_bool_opt(get_val("AllowToAddGuests"))
            guest_access = _as_bool_opt(get_val("AllowGuestsToAccessGroups"))

            if enable_create is not None:
                highlights.append("group creation " + ("on" if enable_create else "off"))
                if enable_create:
                    bump("Low")
                    notes.append("Any user can create Microsoft 365 groups")
                else:
                    notes.append("M365 group creation restricted"
                                 + (f" to {resolve_group(allowed_grp)}" if allowed_grp else ""))
            if allowed_grp:
                highlights.append(f"allowed group: {resolve_group(allowed_grp)}")
            if guests_owner is not None:
                highlights.append("guest owners " + ("allowed" if guests_owner else "blocked"))
                if guests_owner:
                    bump("Medium")
                    notes.append("External guests are permitted to own M365 groups")
            if add_guests is not None:
                highlights.append("add guests " + ("on" if add_guests else "off"))
                if add_guests:
                    bump("Low")
                    notes.append("Group owners can add external guests to M365 groups")
            if guest_access is not None:
                highlights.append("guest access " + ("on" if guest_access else "off"))

        elif tpl_low == "dffd5d46-495d-40a9-8e21-954ff55e198a" or "consent" in name.lower():
            block_risky = _as_bool_opt(get_val("BlockUserConsentForRiskyApps"))
            grp_consent = _as_bool_opt(get_val("EnableGroupSpecificConsent"))
            grp_constrain = str(get_val("ConstrainGroupSpecificConsentToMembersOfGroupId") or "").strip()
            if block_risky is not None:
                highlights.append("block risky consent " + ("on" if block_risky else "off"))
                if not block_risky:
                    bump("Medium")
                    notes.append("User consent for risky apps is not blocked")
                else:
                    notes.append("Risky app user consent blocked")
            if grp_consent is not None:
                highlights.append("group consent " + ("on" if grp_consent else "off"))
                if grp_consent:
                    bump("Low")
                    notes.append("Group owners can consent to apps accessing group data"
                                 + (f" (constrained to {resolve_group(grp_constrain)})"
                                    if grp_constrain else ""))
            if grp_constrain:
                highlights.append(f"constrained to: {resolve_group(grp_constrain)}")

        elif tpl_low == "5cf42378-d67d-4f36-ba46-e8b86229381d" or "password rule" in name.lower():
            thresh = get_val("LockoutThreshold")
            dur = get_val("LockoutDurationInSeconds")
            banned = _as_bool_opt(get_val("EnableBannedPasswordCheck"))
            onprem_mode = str(get_val("BannedPasswordCheckOnPremisesMode") or "").strip()
            onprem_en = _as_bool_opt(get_val("EnableBannedPasswordCheckOnPremises"))
            if thresh is not None and str(thresh).strip():
                highlights.append(f"lockout: {thresh} attempts")
                try:
                    t_int = int(str(thresh).strip())
                    if t_int > 10:
                        bump("Medium")
                        notes.append(f"High Smart Lockout threshold ({t_int} attempts)")
                    else:
                        notes.append(f"Smart Lockout threshold: {t_int}")
                except ValueError:
                    pass
            if dur is not None and str(dur).strip():
                highlights.append(f"duration: {dur}s")
                try:
                    d_int = int(str(dur).strip())
                    if d_int < 60:
                        bump("Low")
                        notes.append(f"Short lockout duration ({d_int}s)")
                except ValueError:
                    pass
            if banned is not None:
                highlights.append("banned passwords " + ("on" if banned else "off"))
                if not banned:
                    bump("Medium")
                    notes.append("Custom banned password list check is disabled")
            if onprem_mode:
                highlights.append(f"on-prem mode: {onprem_mode}")
                if onprem_mode.lower() == "audit":
                    bump("Low")
                    notes.append("On-prem banned password check is in Audit mode (not enforced)")
            elif onprem_en is not None:
                highlights.append("on-prem banned check " + ("on" if onprem_en else "off"))

        if not highlights:
            for k, v in list(values.items())[:4]:
                if v not in (None, ""):
                    highlights.append(f"{k}: {v}")

        summary_text = " \u00b7 ".join(notes) if notes else (
            f"{len(values)} setting value(s)" if values else "No values recorded")
        highlights_text = " \u00b7 ".join(highlights) if highlights else "\u2014"

        f = make_finding(
            check_id="directory_settings", category="tenant", severity=severity,
            title=f"Directory setting: {name}",
            evidence=f"{summary_text} ({highlights_text})" if highlights else summary_text,
            remediation="",
            primary_id=sid,
            object_ids={},
            target={"type": "Directory setting", "name": name, "id": sid},
        )
        f["dir_setting_name"] = name
        f["dir_setting_template_id"] = template_id
        f["dir_setting_highlights"] = highlights_text
        f["dir_setting_summary"] = summary_text
        f["dir_setting_values"] = values
        findings.append(f)

    findings.sort(key=lambda f: (severity_rank(f["severity"]),
                                 (f.get("dir_setting_name") or "").lower()))
    return findings


# ---------------------------------------------------------------------------
# Administrative Units & Scoped Boundaries (Item 9)
# ---------------------------------------------------------------------------

def check_admin_units(ctx):
    """Administrative Units: membership counts, RMAU (isMemberManagementRestricted),
    dynamic membership rules (with modifiable-attribute analysis), and AU-scoped
    directory role holders (active + PIM-eligible)."""
    graph = ctx["graph"]
    aus = graph.get("administrative_unit") or {}
    if not aus:
        return []

    role_sev = ctx["check_cfg"]["directory_roles"]
    include_disabled = ctx["include_disabled"]

    # Map user_id -> privilege severity from privileged_users (if available)
    user_sev = {}
    for uf in ctx.get("user_findings") or []:
        uid = uf.get("user_id")
        if uid:
            user_sev[uid] = uf.get("severity") or "Info"

    def principal_info(pid):
        if pid in graph["user"]:
            u = graph["user"][pid]
            return ("User", u.get("displayName") or u.get("userPrincipalName") or pid,
                    u.get("userPrincipalName") or "")
        if pid in graph["sp"]:
            s = graph["sp"][pid]
            return ("Service Principal",
                    s.get("displayName") or s.get("appDisplayName") or pid, "")
        if pid in graph["group"]:
            g = graph["group"][pid]
            return ("Group", g.get("displayName") or pid, "")
        return ("Principal", pid, "")

    def role_def_name_and_disabled(rd_id):
        rec = graph["role_definition"].get(rd_id) or {}
        name = rec.get("displayName") or _pim_role_def_name(graph, rd_id) or rd_id
        return name, _role_def_disabled(rec)

    # Index AU-scoped role assignments (active + eligible + PIM v2)
    scoped_roles_by_au = defaultdict(list)
    seen_scoped = set()

    def add_scoped(au_id, pid, role_name, sev, eligible=False, disabled=False):
        if au_id not in aus:
            return
        key = (au_id, pid, role_name, bool(eligible))
        if key in seen_scoped:
            return
        seen_scoped.add(key)
        p_kind, p_name, p_upn = principal_info(pid)
        scoped_roles_by_au[au_id].append({
            "principal_id": pid,
            "principal_type": p_kind,
            "principal_name": p_name,
            "principal_upn": p_upn,
            "role": role_name,
            "severity": sev,
            "eligible": bool(eligible),
            "disabled": bool(disabled),
        })

    for ra in graph.get("directory_role_assigns") or []:
        au_ids = role_scope_ids(graph, ra.get("resource_scopes"))
        if not au_ids:
            continue
        rname, rdis = role_def_name_and_disabled(ra.get("role_definition_id"))
        sev = role_sev.get(rname, "Info")
        for au_id in au_ids:
            add_scoped(au_id, ra.get("principal_id") or "", rname, sev,
                       eligible=False, disabled=rdis)

    for ea in graph.get("eligible_role_assigns") or []:
        au_ids = role_scope_ids(graph, ea.get("resource_scopes"))
        if not au_ids:
            continue
        rname, rdis = role_def_name_and_disabled(ea.get("role_definition_id"))
        sev = role_sev.get(rname, "Info")
        for au_id in au_ids:
            add_scoped(au_id, ea.get("principal_id") or "", rname, sev,
                       eligible=True, disabled=rdis)

    for a in graph.get("pim_role_assignments") or []:
        if not is_pim_directory_assignment(graph, a):
            continue
        au_ids = role_scope_ids(graph, a.get("scoped_resource_id"))
        if not au_ids:
            continue
        pid = (graph.get("pim_assign_subject") or {}).get(a["id"]) or a.get("subject_id") or ""
        if not pid:
            continue
        elig = (a.get("assignment_state") or "").lower() == "eligible"
        rname, rdis = role_def_name_and_disabled(a.get("role_definition_id"))
        sev = role_sev.get(rname, "Info")
        for au_id in au_ids:
            add_scoped(au_id, pid, rname, sev, eligible=elig, disabled=rdis)

    findings = []
    for au_id, rec in sorted(aus.items()):
        if not include_disabled and rec.get("deletionTimestamp"):
            continue
        name = rec.get("displayName") or au_id
        restricted = bool(rec.get("isMemberManagementRestricted") in (1, True))
        visibility = rec.get("visibility") or ""
        rule = (rec.get("membershipRule") or "").strip()
        dynamic = (bool(rule) and rule not in ("[]",)) or (
            str(rec.get("membershipType") or "").lower() == "dynamic")
        mem_type = "Dynamic" if dynamic else (rec.get("membershipType") or "Assigned")
        dyn_attrs, dyn_mods = classify_dynamic_rule(rule) if (dynamic and rule) else ([], [])

        u_ids = sorted(graph.get("au_member_user", {}).get(au_id, set()))
        g_ids = sorted(graph.get("au_member_group", {}).get(au_id, set()))
        d_ids = sorted(graph.get("au_member_device", {}).get(au_id, set()))

        members_users = []
        priv_member_count = 0
        for uid in u_ids:
            u = graph["user"].get(uid) or {}
            sev = user_sev.get(uid, "Info")
            priv = is_privileged(sev)
            if priv:
                priv_member_count += 1
            members_users.append({
                "id": uid,
                "name": u.get("displayName") or u.get("userPrincipalName") or uid,
                "upn": u.get("userPrincipalName") or "",
                "severity": sev,
                "privileged": priv,
            })
        members_users.sort(key=lambda m: (not m["privileged"], (m["name"] or "").lower()))

        members_groups = [
            {"id": gid, "name": (graph["group"].get(gid) or {}).get("displayName") or gid}
            for gid in g_ids
        ]
        members_devices = [
            {"id": did, "name": (graph["device"].get(did) or {}).get("displayName") or did}
            for did in d_ids
        ]

        scoped_roles = sorted(
            scoped_roles_by_au.get(au_id, []),
            key=lambda r: (bool(r.get("eligible")),
                           severity_rank(r.get("severity", "Info")),
                           (r.get("principal_name") or "").lower()),
        )
        active_priv_scoped = [
            r for r in scoped_roles
            if not r.get("eligible") and not r.get("disabled")
            and is_privileged(r.get("severity", "Info"))
        ]
        user_mod_dynamic = "User modifiable" in dyn_mods

        # Rating:
        # - Dynamic AU controllable by user-modifiable attributes -> High if RMAU or has privileged scoped roles, else Medium
        # - Active Critical/High scoped role holders -> Medium (especially when targeting privileged members)
        # - Eligible-only privileged scoped role holders or non-user-modifiable dynamic AU with scoped admins -> Low
        # - Otherwise Info
        if user_mod_dynamic and (restricted or active_priv_scoped):
            severity = "High"
        elif user_mod_dynamic:
            severity = "Medium"
        elif active_priv_scoped:
            severity = "Medium"
        elif any(is_privileged(r.get("severity", "Info")) for r in scoped_roles):
            severity = "Low"
        else:
            severity = "Info"

        member_total = len(u_ids) + len(g_ids) + len(d_ids)
        parts = [
            "RMAU (restricted)" if restricted else "Standard AU",
            f"{mem_type} membership",
            f"{len(u_ids)} user(s), {len(g_ids)} group(s), {len(d_ids)} device(s)",
        ]
        if scoped_roles:
            parts.append(f"{len(scoped_roles)} scoped role holder(s)")
        if priv_member_count:
            parts.append(f"{priv_member_count} privileged member(s)")
        if dyn_mods:
            parts.append("rule modifiable by: " + ", ".join(dyn_mods))

        f = make_finding(
            check_id="admin_units", category="tenant", severity=severity,
            title=f"Administrative Unit: {name}",
            evidence=" \u00b7 ".join(parts),
            remediation="",
            primary_id=au_id,
            object_ids={},
            target={"type": "Administrative Unit", "name": name, "id": au_id},
        )
        f["au_id"] = au_id
        f["au_name"] = name
        f["au_description"] = rec.get("description") or ""
        f["au_restricted"] = restricted
        f["au_visibility"] = visibility
        f["au_mem_type"] = mem_type
        f["au_dynamic"] = dynamic
        f["au_dyn_rule"] = rule if dynamic else ""
        f["au_dyn_attrs"] = dyn_attrs
        f["au_dyn_mods"] = dyn_mods
        f["au_processing_state"] = rec.get("membershipRuleProcessingState") or ""
        f["au_scoped_roles"] = scoped_roles
        f["au_member_count"] = member_total
        f["au_user_count"] = len(u_ids)
        f["au_group_count"] = len(g_ids)
        f["au_device_count"] = len(d_ids)
        f["au_priv_member_count"] = priv_member_count
        f["au_users"] = members_users
        f["au_groups"] = members_groups
        f["au_devices"] = members_devices
        findings.append(f)

    findings.sort(key=lambda f: (severity_rank(f["severity"]),
                                 (f.get("au_name") or "").lower()))
    return findings
