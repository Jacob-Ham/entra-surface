"""Group roster and membership checks."""
from __future__ import annotations

import re
from collections import defaultdict

from ..findings import is_privileged, make_finding, severity_rank
from ..graph import (
    compute_effective_group_membership, group_owner_chain,
    group_parents_index, json_list,
)
# Which role class can fabricate membership in a dynamic group by editing the
# referenced user attribute (Entra's rule grammar: `user.<attribute>`). A group
# is tagged per category only when EVERY attribute referenced by its rule is
# modifiable by that role class.
DYN_USER_MODIFIABLE = {
    "givenName", "surname", "streetAddress", "state", "postalCode", "country",
    "telephoneNumber", "mobile", "otherMails",
}
DYN_DIRECTORY_WRITER = {
    "displayName", "city", "companyName", "country", "department",
    "facsimileTelephoneNumber", "givenName", "jobTitle", "mailNickname", "mobile",
    "physicalDeliveryOfficeName", "postalCode", "state", "streetAddress", "surname",
    "telephoneNumber", "proxyAddresses",
}
DYN_USER_ADMINISTRATOR = {
    "accountEnabled", "mail", "userPrincipalName", "userType", "usageLocation",
    "employeeId", "employeeHireDate", "passwordPolicies", "preferredLanguage",
    "sipProxyAddress", "otherMails",
}
DYN_PEOPLE_ADMINISTRATOR = {
    "displayName", "givenName", "surname", "department", "jobTitle", "mobile",
    "telephoneNumber", "physicalDeliveryOfficeName", "city", "state", "postalCode",
    "country", "streetAddress", "companyName",
}

DYNAMIC_RULE_CATEGORIES = [
    ("User modifiable", DYN_USER_MODIFIABLE),
    ("Directory Writer", DYN_DIRECTORY_WRITER),
    ("User Administrator", DYN_USER_ADMINISTRATOR),
    ("People Administrator", DYN_PEOPLE_ADMINISTRATOR),
]


def classify_dynamic_rule(rule):
    """Extract user-attribute references from an Entra membership rule and map
    them onto the role classes that could modify those attributes.

    A role class is only tagged when it can modify EVERY attribute referenced
    by the rule; attributes outside all known sets tag nothing."""
    rule = rule or ""
    attrs = set(re.findall(r"user\.([A-Za-z]+)", rule))
    # also catch bare attribute tokens (rules without the user. prefix)
    for name in set().union(*[c for _, c in DYNAMIC_RULE_CATEGORIES]):
        if re.search(rf"(?<![A-Za-z]){re.escape(name)}(?![A-Za-z])", rule):
            attrs.add(name)
    matched = sorted(attrs)
    mods = [label for label, cat in DYNAMIC_RULE_CATEGORIES
            if attrs and attrs <= cat]
    return matched, mods

from ..roles import (
    _pim_role_def_name, compute_group_eligible_roles, compute_group_roles,
    direct_directory_roles_by_sp, direct_directory_roles_by_user,
    is_pim_directory_assignment, merge_role_entry, resolve_group_role_paths,
    role_display_name, role_rating_severity,
)


def check_groups(ctx):
    """One row per group: directory roles carried by the group, role-capability
    (assignable / role-bearing / nested), dynamic membership rules, owners, and
    privileged / service-principal members. User members carry role tags for
    their own directory roles plus the roles the group grants them, resolved
    through nested group membership with the group path to each role."""
    graph = ctx["graph"]
    role_sev = ctx["check_cfg"]["directory_roles"]
    capable = ctx["capable_groups"]
    group_roles = ctx["group_roles"]
    group_eligible_roles = ctx.get("group_eligible_roles") or {}
    analysis_indexes = ctx.get("analysis_indexes") or {}
    parents_by_child = analysis_indexes.get("parents_by_child") or graph.get(
        "group_parents") or group_parents_index(graph["group_member_group"])
    effective = analysis_indexes.get("effective_membership") \
        or compute_effective_group_membership(graph)

    # direct directory roles per user (drives the privileged-member column)
    user_roles = ctx.get("direct_user_roles")
    if user_roles is None:
        user_roles = direct_directory_roles_by_user(graph, role_sev)

    def user_primary(uid):
        u = graph["user"].get(uid)
        if not u:
            return uid
        return u.get("userPrincipalName") or u.get("displayName") or uid

    def group_label(gid):
        rec = graph["group"].get(gid)
        return rec.get("displayName") if rec else gid

    def sp_label(sp_oid):
        rec = graph["sp"].get(sp_oid)
        return (rec.get("displayName") or rec.get("appDisplayName") or sp_oid) if rec else sp_oid

    # Roles members inherit through nested group membership, with the group
    # path from the viewed group to each role-bearing group.
    role_path_cache = {}

    def role_paths_for(gid):
        if gid not in role_path_cache:
            role_path_cache[gid] = resolve_group_role_paths(
                gid, group_roles, graph["group_member_group"], group_label,
                parents_by_child=parents_by_child)
        return role_path_cache[gid]

    # A member's group-derived roles come from their own *direct* groups and
    # keep the real intermediate path (Helpdesk -> Tier 2 -> Root).
    direct_groups_by_user = defaultdict(set)
    for direct_gid, uids in graph["group_member_user"].items():
        for uid in uids:
            direct_groups_by_user[uid].add(direct_gid)
    member_roles_cache = {}

    def member_group_roles(uid):
        if uid not in member_roles_cache:
            merged = {}
            for direct_gid in direct_groups_by_user.get(uid, ()):
                for r in role_paths_for(direct_gid):
                    if r["name"] not in merged:
                        merged[r["name"]] = dict(r)
                    else:
                        merge_role_entry(merged[r["name"]], r)
            member_roles_cache[uid] = list(merged.values())
        return member_roles_cache[uid]

    # direct directory roles per SP (memberships + role assignments)
    sp_dir_roles = ctx.get("direct_sp_roles")
    if sp_dir_roles is None:
        sp_dir_roles = direct_directory_roles_by_sp(graph, role_sev)
    sp_resolver = ctx.get("sp_dir_resolver")

    # privileged app-role assignments per SP, rated by the resources config
    # (same criticality tags as the priv_app_ownership findings)
    sp_priv_grants = defaultdict(list)
    for ra in graph["role_assigns"]:
        if ra["principal_type"] != "ServicePrincipal":
            continue
        info = ctx["resource_index"].get(ra["resource_id"], {}).get(ra["app_role_id"])
        if info:
            sp_priv_grants[ra["principal_id"]].append({
                "name": info["value"],
                "severity": info["severity"],
                "resource": ctx["resource_names"].get(ra["resource_id"], ra["resource_id"]),
            })

    findings = []
    for gid, rec in graph["group"].items():
        name = rec.get("displayName") or gid
        types = [t for t in json_list(rec.get("groupTypes")) if isinstance(t, str)]
        visibility = rec.get("visibility") or ""
        is_public = rec.get("isPublic") in (1, True)
        mail = rec.get("mailEnabled") in (1, True)
        synced = (rec.get("dirSyncEnabled") in (1, True)
                  or bool(rec.get("onPremisesSecurityIdentifier")))
        rule = (rec.get("membershipRule") or "").strip()
        dynamic = bool(rule) and rule not in ("[]",)
        if dynamic:
            dyn_attrs, dyn_mods = classify_dynamic_rule(rule)
        else:
            dyn_attrs, dyn_mods = [], []
        assignable = rec.get("isAssignableToRole") in (1, True)
        az_roles = sorted(ctx["graph"]["az_roles"].get(gid, []),
                          key=lambda a: (a.get("eligible", False), a["role"].lower()))

        dir_roles = group_roles.get(gid, [])
        eligible_roles = [dict(r) for r in group_eligible_roles.get(gid, [])]
        # enrich group eligibility with scope + PIM v2 schedule details
        for r in eligible_roles:
            for a in (graph.get("pim_role_assignments") or []):
                if (a.get("assignment_state") or "").lower() != "eligible":
                    continue
                if not is_pim_directory_assignment(graph, a):
                    continue
                subject = graph["pim_assign_subject"].get(a["id"]) or a.get("subject_id")
                if subject != gid:
                    continue
                if _pim_role_def_name(graph, a.get("role_definition_id")) != r["name"]:
                    continue
                r["schedule"] = {
                    "permanent": bool(a.get("is_permanent")),
                    "member_type": a.get("member_type") or "",
                    "start": str(a.get("start") or "")[:10],
                    "end": str(a.get("end") or "")[:10],
                    "assignment_state": a.get("assignment_state") or "",
                    "status": a.get("status") or "",
                }
                break
        group_role_tags = role_paths_for(gid)
        parents = sorted((graph["group"].get(p) or {}).get("displayName") or p
                         for p in parents_by_child.get(gid, ()))
        children = sorted((graph["group"].get(c) or {}).get("displayName") or c
                          for c in graph["group_member_group"].get(gid, ()))
        sp_members = []
        for s in sorted(effective["sps_by_group"].get(gid, set())):
            if s not in graph["sp"]:
                continue
            tags = {}
            if sp_resolver is not None:
                sp_roles = [r for r in sp_resolver(s) if not r.get("eligible")]
            else:
                sp_roles = list(sp_dir_roles.get(s, []))
            for r in sp_roles:
                tags[r["name"]] = {
                    "name": r["name"], "severity": r["severity"],
                    "path": list(r["path"]) if r.get("path") is not None else None,
                    "kind": "dir", "scope": r.get("scope"),
                    "scope_limited": r.get("scope_limited", False),
                    "disabled": r.get("disabled", False),
                }
            for r in group_role_tags:
                if r["name"] not in tags:
                    tags[r["name"]] = {
                        "name": r["name"], "severity": r["severity"],
                        "path": list(r["path"]), "kind": "dir",
                        "scope": r.get("scope"),
                        "scope_limited": r.get("scope_limited", False),
                        "disabled": r.get("disabled", False),
                    }
            for g in sp_priv_grants.get(s, []):
                key = f"app:{g['name']}"
                if key not in tags:
                    tags[key] = {"name": g["name"], "severity": g["severity"],
                                 "path": None, "kind": "app", "resource": g["resource"]}
            sp_members.append({
                "id": s,
                "name": graph["sp"][s].get("displayName") or s,
                "enabled": bool(graph["sp"][s].get("accountEnabled")),
                "roles": sorted(tags.values(),
                                key=lambda r: severity_rank(role_rating_severity(r))
                                if r.get("kind") == "dir" else severity_rank(r["severity"])),
            })
        sp_members.sort(key=lambda m: (m["name"] or "").lower())

        owner_sps, owner_users = group_owner_chain(graph, gid)
        owners = sorted(user_primary(u) for u in owner_users if u in graph["user"])
        owner_sp_names = sorted(sp_label(s) for s in owner_sps if s in graph["sp"])

        members = []
        for uid in sorted(effective["users_by_group"].get(gid, set())):
            if uid not in graph["user"]:
                continue
            u = graph["user"][uid]
            merged = {}
            for r in user_roles.get(uid, []):
                entry = dict(r)
                entry["path"] = None
                merged[r["name"]] = entry
            for r in member_group_roles(uid):
                if r["name"] not in merged:
                    merged[r["name"]] = dict(r)
                else:
                    merge_role_entry(merged[r["name"]], r)
            roles = sorted(merged.values(),
                           key=lambda r: severity_rank(role_rating_severity(r)))
            members.append({
                "name": u.get("displayName") or uid,
                "upn": u.get("userPrincipalName") or "",
                "roles": roles,
                "privileged": any(is_privileged(role_rating_severity(r)) for r in roles),
            })
        members.sort(key=lambda m: (not m["privileged"], (m["name"] or "").lower()))
        priv_members = [m for m in members if m["privileged"]]

        role_sevs = [role_rating_severity(r) for r in dir_roles]
        if role_sevs:
            severity = min(role_sevs, key=severity_rank)
        elif assignable:
            severity = "High"
        elif gid in capable:
            severity = "Medium"
        else:
            severity = "Info"

        parts = []
        if dir_roles:
            parts.append("grants " + ", ".join(sorted({r["name"] for r in dir_roles})))
        if eligible_roles:
            parts.append(f"{len(eligible_roles)} PIM-eligible role(s)")
        if assignable:
            parts.append("assignable to role")
        if dynamic:
            parts.append("auto-membership rule")
        if priv_members:
            parts.append(f"{len(priv_members)} privileged member(s)")
        if sp_members:
            parts.append(f"{len(sp_members)} SP member(s)")
        if az_roles:
            parts.append("ARM roles: " + ", ".join(sorted({a["role"] for a in az_roles})))

        f = make_finding(
            check_id="groups", category="groups",
            severity=severity,
            title=f"Group: {name}",
            evidence=" · ".join(parts) or "no privilege signals captured",
            remediation=("Review the group's membership, owners, and role assignments; "
                         "members inherit directory roles placed on the group, so restrict "
                         "both the roles and who can join."),
            primary_id=gid,
            object_ids={},
            target={"type": "Group", "name": name, "id": gid},
            status=None,
        )
        f["group_id"] = gid
        f["group_name"] = name
        f["group_source"] = "AD" if synced else "Cloud"
        f["group_synced"] = synced
        f["types"] = types
        f["visibility"] = visibility
        f["is_public"] = is_public
        f["mail"] = mail
        f["rule"] = rule
        f["dynamic"] = dynamic
        f["assignable"] = assignable
        f["dir_roles"] = dir_roles
        f["eligible_roles"] = eligible_roles
        f["parents"] = parents
        f["children"] = children
        f["owners"] = owners + [f"{n} (service principal)" for n in owner_sp_names]
        f["owner_sps"] = owner_sp_names
        f["members"] = members
        f["sp_members"] = sp_members
        device_members = effective["devices_by_group"].get(gid, set())
        f["device_member_count"] = len(device_members)
        f["nested_group_count"] = len(effective["groups_by_group"].get(gid, set()))
        f["member_count"] = len(members) + len(sp_members) + len(device_members)
        f["user_member_count"] = len(members)
        f["priv_member_count"] = len(priv_members)
        f["dyn_rule"] = rule if dynamic else ""
        f["dyn_attrs"] = dyn_attrs
        f["dyn_mods"] = dyn_mods
        f["az_roles"] = az_roles
        findings.append(f)

    findings.sort(key=lambda f: (severity_rank(f["severity"]), (f["group_name"] or "").lower()))
    return findings


def check_group_access_exposure(ctx):
    """Public / self-joinable M365 groups and non-admin-owned groups granting
    app access, roles, Azure RBAC, or nested membership in higher-value groups."""
    graph = ctx["graph"]
    groups = graph.get("group") or {}
    if not groups:
        return []

    role_sev = ctx["check_cfg"]["directory_roles"]
    capable = ctx["capable_groups"]
    group_roles = ctx["group_roles"]
    group_eligible_roles = ctx.get("group_eligible_roles") or {}
    analysis_indexes = ctx.get("analysis_indexes") or {}
    parents_by_child = (analysis_indexes.get("parents_by_child")
                        or graph.get("group_parents")
                        or group_parents_index(graph["group_member_group"]))
    effective = (analysis_indexes.get("effective_membership")
                 or compute_effective_group_membership(graph))

    # Determine which users are directory-role admins (Critical/High active roles)
    admin_user_ids = set()
    direct_user_roles = ctx.get("direct_user_roles")
    if direct_user_roles is None:
        direct_user_roles = direct_directory_roles_by_user(graph, role_sev)
    for uid, roles in direct_user_roles.items():
        if any(is_privileged(role_rating_severity(r)) for r in roles):
            admin_user_ids.add(uid)
    for gid, roles in group_roles.items():
        if any(is_privileged(role_rating_severity(r)) for r in roles):
            admin_user_ids |= effective["users_by_group"].get(gid, set())

    # Map user_id -> privilege severity from privileged_users (includes app owners, etc.)
    priv_user_ids = set(admin_user_ids)
    for uf in ctx.get("user_findings") or []:
        if is_privileged(uf.get("severity") or "Info") and uf.get("user_id"):
            priv_user_ids.add(uf["user_id"])

    # App role assignments granted directly to groups (SSO/app access)
    apps_by_group = defaultdict(list)
    for ra in graph.get("role_assigns") or []:
        pid = ra.get("principal_id")
        if pid not in groups:
            continue
        res_id = ra.get("resource_id") or ""
        res_sp = graph["sp"].get(res_id) or {}
        res_name = (res_sp.get("displayName") or res_sp.get("appDisplayName")
                    or res_id or "Application")
        if res_name not in apps_by_group[pid]:
            apps_by_group[pid].append(res_name)
    for gid in apps_by_group:
        apps_by_group[gid].sort(key=str.lower)

    def group_label(gid):
        rec = groups.get(gid)
        return (rec.get("displayName") or gid) if rec else gid

    def user_label(uid):
        u = graph["user"].get(uid)
        if not u:
            return uid
        return u.get("userPrincipalName") or u.get("displayName") or uid

    # Ancestor walk (cycle-safe) to detect nesting under higher-value parents
    def ancestor_ids(gid):
        out = set()
        stack = list(parents_by_child.get(gid, ()))
        while stack:
            cur = stack.pop()
            if cur in out or cur == gid:
                continue
            out.add(cur)
            stack.extend(parents_by_child.get(cur, ()))
        return out

    # Precompute role paths per group
    role_path_cache = {}

    def role_paths_for(gid):
        if gid not in role_path_cache:
            role_path_cache[gid] = resolve_group_role_paths(
                gid, group_roles, graph["group_member_group"], group_label,
                parents_by_child=parents_by_child)
        return role_path_cache[gid]

    findings = []
    for gid, rec in sorted(groups.items()):
        name = rec.get("displayName") or gid
        types = [t for t in json_list(rec.get("groupTypes")) if isinstance(t, str)]
        visibility = (rec.get("visibility") or "").strip()
        is_unified = any(t.lower() == "unified" for t in types)
        is_public = (visibility.lower() == "public" or rec.get("isPublic") in (1, True))
        rule = (rec.get("membershipRule") or "").strip()
        dynamic = bool(rule) and rule not in ("[]",)
        synced = (rec.get("dirSyncEnabled") in (1, True)
                  or bool(rec.get("onPremisesSecurityIdentifier")))
        assignable = rec.get("isAssignableToRole") in (1, True)

        dir_roles = role_paths_for(gid)
        elig_roles = list(group_eligible_roles.get(gid, []))
        az_roles = list(graph["az_roles"].get(gid, []))
        app_grants = apps_by_group.get(gid, [])

        ancestors = ancestor_ids(gid)
        parent_names = sorted(group_label(p) for p in parents_by_child.get(gid, ()))
        child_names = sorted(group_label(c) for c in graph["group_member_group"].get(gid, ()))
        high_value_ancestors = []
        for anc in sorted(ancestors):
            anc_reasons = []
            if group_roles.get(anc) or group_eligible_roles.get(anc) or anc in capable:
                anc_reasons.append("roles")
            if apps_by_group.get(anc):
                anc_reasons.append(f"{len(apps_by_group[anc])} app(s)")
            if graph["az_roles"].get(anc):
                anc_reasons.append("Azure RBAC")
            if anc_reasons:
                high_value_ancestors.append(f"{group_label(anc)} ({', '.join(anc_reasons)})")

        eff_users = effective["users_by_group"].get(gid, set())
        eff_sps = effective["sps_by_group"].get(gid, set())
        eff_devices = effective["devices_by_group"].get(gid, set())
        priv_member_count = sum(1 for uid in eff_users if uid in priv_user_ids)
        member_count = len(eff_users) + len(eff_sps) + len(eff_devices)

        owner_sps, owner_users = group_owner_chain(graph, gid)
        human_owners = sorted(uid for uid in owner_users if uid in graph["user"])
        non_admin_owners = [uid for uid in human_owners if uid not in admin_user_ids]

        has_direct_or_inherited_access = bool(
            dir_roles or elig_roles or assignable or gid in capable
            or app_grants or az_roles or high_value_ancestors
        )

        # Public M365 group signal: public group with app assignments, Azure RBAC,
        # roles/capable, dynamic/nested relationships, or privileged/SP members.
        public_triggered = bool(
            is_public and (
                has_direct_or_inherited_access
                or dynamic or parent_names or child_names
                or priv_member_count or eff_sps
            )
        )
        # Non-admin-owned group signal: at least one non-admin human owner AND
        # grants app access, roles, Azure RBAC, or nests into a higher-value group.
        non_admin_owner_triggered = bool(
            non_admin_owners and has_direct_or_inherited_access
        )

        if not public_triggered and not non_admin_owner_triggered:
            continue

        flags = []
        if public_triggered:
            flags.append("Public M365 group" if is_unified else "Public group")
        if non_admin_owner_triggered:
            flags.append("Non-admin owner")
        if dynamic:
            flags.append("Dynamic")
        if high_value_ancestors:
            flags.append("Nested in privileged group")
        elif parent_names or child_names:
            flags.append("Nested")

        access_bits = []
        if dir_roles:
            access_bits.append("Dir roles: " + ", ".join(sorted({r["name"] for r in dir_roles})))
        if elig_roles:
            access_bits.append("Eligible: " + ", ".join(sorted({r["name"] for r in elig_roles})))
        if assignable and not dir_roles:
            access_bits.append("Role-assignable")
        if app_grants:
            shown = ", ".join(app_grants[:4])
            if len(app_grants) > 4:
                shown += f" (+{len(app_grants) - 4})"
            access_bits.append(f"Apps ({len(app_grants)}): {shown}")
        if az_roles:
            az_names = sorted({a["role"] for a in az_roles})
            access_bits.append("Azure RBAC: " + ", ".join(az_names[:4])
                               + (f" (+{len(az_names) - 4})" if len(az_names) > 4 else ""))
        if high_value_ancestors:
            access_bits.append("Ancestors: " + ", ".join(high_value_ancestors[:3])
                               + (f" (+{len(high_value_ancestors) - 3})"
                                  if len(high_value_ancestors) > 3 else ""))
        if not access_bits and priv_member_count:
            access_bits.append(f"{priv_member_count} privileged member(s)")
        if not access_bits and eff_sps:
            access_bits.append(f"{len(eff_sps)} SP member(s)")

        # Severity calculation
        role_sevs = [role_rating_severity(r) for r in dir_roles]
        az_sevs = [a.get("severity") or "Info" for a in az_roles]
        best_dir = min(role_sevs, key=severity_rank) if role_sevs else "Info"
        best_az = min(az_sevs, key=severity_rank) if az_sevs else "Info"

        if best_dir == "Critical":
            severity = "Critical"
        elif best_dir == "High" or best_az in ("Critical", "High"):
            severity = "High"
        elif public_triggered and (app_grants or az_roles or high_value_ancestors or assignable):
            severity = "High"
        elif non_admin_owner_triggered and (app_grants or az_roles or high_value_ancestors
                                            or assignable or elig_roles):
            severity = "Medium"
        elif best_dir == "Medium" or best_az == "Medium":
            severity = "Medium"
        else:
            severity = "Low"

        owner_labels = [user_label(uid) for uid in non_admin_owners]
        if not owner_labels:
            owner_labels = [user_label(uid) for uid in human_owners]

        f = make_finding(
            check_id="group_access_exposure", category="groups", severity=severity,
            title=f"Exposed group: {name}",
            evidence=" \u00b7 ".join(flags) + (" — " + " \u00b7 ".join(access_bits) if access_bits else ""),
            remediation="",
            primary_id=gid,
            object_ids={},
            target={"type": "Group", "name": name, "id": gid},
            status=None,
        )
        f["group_id"] = gid
        f["group_name"] = name
        f["group_source"] = "AD" if synced else "Cloud"
        f["group_synced"] = synced
        f["types"] = types
        f["visibility"] = visibility
        f["is_public"] = is_public
        f["mail"] = rec.get("mailEnabled") in (1, True)
        f["dynamic"] = dynamic
        f["assignable"] = assignable
        f["dir_roles"] = dir_roles
        f["eligible_roles"] = elig_roles
        f["dyn_rule"] = rule if dynamic else ""
        f["member_count"] = member_count
        f["priv_member_count"] = priv_member_count
        f["owners"] = [user_label(uid) for uid in human_owners]
        f["non_admin_owners"] = owner_labels
        f["exposure_flags"] = flags
        f["exposure_access"] = " \u00b7 ".join(access_bits)
        f["app_grants"] = app_grants
        f["az_roles"] = az_roles
        findings.append(f)

    findings.sort(key=lambda f: (severity_rank(f["severity"]),
                                 (f.get("group_name") or "").lower()))
    return findings
