"""Devices inventory & privileged-user device mapping check.

Operates on Member-readable /devices + /devices/{id}/registeredOwners data
already collected into SQLite (Devices + lnk_device_owner).
"""
from __future__ import annotations

import datetime

from ..findings import is_privileged, make_finding, severity_rank
from ..util import parse_datetime


TRUST_TYPE_LABELS = {
    "azuread": "Entra joined",
    "serverad": "Hybrid joined",
    "workplace": "Entra registered (BYOD)",
}

STALE_WARN_DAYS = 90
STALE_HIGH_DAYS = 180


def _bool_opt(value):
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    low = str(value).strip().lower()
    if low in ("true", "1", "yes"):
        return True
    if low in ("false", "0", "no"):
        return False
    return None


def _trust_label(raw):
    text = str(raw or "").strip()
    if not text:
        return "Unknown"
    return TRUST_TYPE_LABELS.get(text.lower(), text)


def check_devices(ctx):
    """Full device inventory with OS/version, join type, compliance/management
    posture, last-logon staleness, and privileged-user ownership correlation."""
    graph = ctx["graph"]
    devices = graph.get("device") or {}
    if not devices:
        return []

    include_disabled = ctx["include_disabled"]
    groups_by_device = ((ctx.get("analysis_indexes") or {}).get("groups_by_device") or {})

    # Map user_id -> (severity, role names) from privileged_users check
    user_priv = {}
    for uf in ctx.get("user_findings") or []:
        uid = uf.get("user_id")
        if uid:
            user_priv[uid] = {
                "severity": uf.get("severity") or "Info",
                "roles": [r["name"] for r in (uf.get("roles") or [])],
            }

    now = datetime.datetime.now(datetime.timezone.utc)
    findings = []

    for did, rec in sorted(devices.items()):
        enabled = bool(rec.get("accountEnabled")) and not rec.get("deletionTimestamp")
        if not include_disabled and not enabled:
            continue

        name = rec.get("displayName") or did
        os_type = (rec.get("deviceOSType") or "").strip() or "Unknown"
        os_ver = (rec.get("deviceOSVersion") or "").strip()
        trust_raw = (rec.get("deviceTrustType") or "").strip()
        trust = _trust_label(trust_raw)
        is_byod = trust_raw.lower() == "workplace"
        ownership = (rec.get("deviceOwnership") or "").strip()
        model = " ".join(p for p in (
            (rec.get("deviceManufacturer") or "").strip(),
            (rec.get("deviceModel") or "").strip()) if p)
        domain = (rec.get("domainName") or "").strip()

        compliant = _bool_opt(rec.get("isCompliant"))
        managed = _bool_opt(rec.get("isManaged"))
        rooted = bool(_bool_opt(rec.get("isRooted")))
        synced = bool(rec.get("dirSyncEnabled") in (1, True)
                      or rec.get("onPremisesSecurityIdentifier"))

        last_dt = parse_datetime(rec.get("approximateLastLogonTimestamp"))
        last_str = ""
        stale_days = None
        if last_dt is not None:
            if last_dt.tzinfo is None:
                last_dt = last_dt.replace(tzinfo=datetime.timezone.utc)
            last_str = last_dt.strftime("%Y-%m-%d")
            stale_days = max(0, (now - last_dt).days)

        # Registered owners + privilege correlation
        owner_ids = sorted(graph.get("device_owners", {}).get(did, set()))
        owners = []
        owner_max_sev = "Info"
        for uid in owner_ids:
            u = graph["user"].get(uid)
            if not u:
                continue
            p_info = user_priv.get(uid) or {"severity": "Info", "roles": []}
            sev = p_info["severity"]
            if severity_rank(sev) < severity_rank(owner_max_sev):
                owner_max_sev = sev
            owners.append({
                "object_id": uid,
                "display_name": u.get("displayName") or u.get("userPrincipalName") or uid,
                "upn": u.get("userPrincipalName") or "",
                "enabled": bool(u.get("accountEnabled")),
                "severity": sev,
                "roles": p_info["roles"],
            })
        owners.sort(key=lambda o: (severity_rank(o["severity"]),
                                   (o["display_name"] or "").lower()))

        has_priv_owner = is_privileged(owner_max_sev)
        dev_groups = sorted(
            ((graph["group"].get(gid) or {}).get("displayName") or gid)
            for gid in groups_by_device.get(did, set())
        )

        # Tags
        tags = []
        if has_priv_owner:
            tags.append("Privileged owner")
            if managed is False:
                tags.append("Unmanaged + Privileged")
            if compliant is False:
                tags.append("Non-compliant + Privileged")
            if is_byod:
                tags.append("BYOD + Privileged")
        if rooted:
            tags.append("Rooted")
        if stale_days is not None:
            if stale_days >= STALE_HIGH_DAYS:
                tags.append(f"Stale (>{STALE_HIGH_DAYS}d)")
            elif stale_days >= STALE_WARN_DAYS:
                tags.append(f"Stale (>{STALE_WARN_DAYS}d)")
        if not enabled:
            tags.append("Disabled")

        # Severity rating
        if not enabled:
            severity = "Info"
        elif has_priv_owner and rooted:
            severity = "Critical" if owner_max_sev == "Critical" else "High"
        elif has_priv_owner and (compliant is False or managed is False or is_byod):
            severity = "High"
        elif has_priv_owner:
            severity = "Medium"
        elif rooted:
            severity = "Medium"
        elif (stale_days is not None and stale_days >= STALE_HIGH_DAYS) or compliant is False:
            severity = "Low"
        else:
            severity = "Info"

        compliant_label = ("Compliant" if compliant is True
                           else ("Non-compliant" if compliant is False else "Unknown"))
        managed_label = ("Managed" if managed is True
                         else ("Unmanaged" if managed is False else "Unknown"))

        ev_parts = [
            f"{os_type} {os_ver}".strip(),
            trust,
            compliant_label,
            managed_label,
        ]
        if last_str:
            ev_parts.append(f"last sign-in {last_str}"
                            + (f" ({stale_days}d)" if stale_days is not None else ""))
        if owners:
            ev_parts.append("owner: " + ", ".join(
                o["upn"] or o["display_name"] for o in owners[:3]))
        if tags:
            ev_parts.append("tags: " + ", ".join(tags))

        f = make_finding(
            check_id="devices", category="devices", severity=severity,
            title=f"Device: {name}",
            evidence=" \u00b7 ".join(ev_parts),
            remediation="",
            primary_id=did,
            object_ids={"device": {did}, "user": {o["object_id"] for o in owners}},
            target={"type": "Device", "name": name, "id": did},
            status={"label": "Enabled" if enabled else "Disabled", "enabled": enabled},
        )
        f["device_id"] = did
        f["device_name"] = name
        f["dev_os"] = os_type
        f["dev_os_version"] = os_ver
        f["dev_trust"] = trust
        f["dev_trust_raw"] = trust_raw
        f["dev_ownership"] = ownership
        f["dev_model"] = model
        f["dev_domain"] = domain
        f["dev_compliant"] = compliant
        f["dev_compliant_label"] = compliant_label
        f["dev_managed"] = managed
        f["dev_managed_label"] = managed_label
        f["dev_rooted"] = rooted
        f["dev_synced"] = synced
        f["dev_last_logon"] = last_str
        f["dev_stale_days"] = stale_days
        f["dev_owners"] = owners
        f["dev_owner_max_sev"] = owner_max_sev
        f["dev_has_priv_owner"] = has_priv_owner
        f["dev_tags"] = tags
        f["dev_groups"] = dev_groups
        f["dev_enabled"] = enabled
        findings.append(f)

    findings.sort(key=lambda f: (severity_rank(f["severity"]),
                                 not f.get("dev_has_priv_owner"),
                                 (f.get("device_name") or "").lower()))
    return findings
