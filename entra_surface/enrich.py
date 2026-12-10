"""Low-privilege authentication enrichment for collected databases.

The public ``GetCredentialType`` endpoint (the same one the Microsoft login
page uses, and what CredSpy wraps) is queried for every selected user.  Only
the information a low-privilege actor can obtain is collected:

* unauthenticated account/method discovery via ``GetCredentialType``
* collected database context for the selected user (display name, type, sync)
* optionally, a best-effort check of what the currently selected Graph token
  can read for its own owner (``/me`` and ``/me/authentication/methods``)

Certificate-based authentication is deliberately not inferred per user.  CBA
is an authentication-methods policy capability, and ``GetCredentialType`` can
only report tenant/domain availability; the tab surfaces that as a tenant-wide
callout.  Results are stored in an ``AuthEnrichment`` table in the selected
database and kept in memory for the Collect tab.  The worker backs off on
AAD/MSA throttling and never treats a throttled lookup as a non-existent
account.
"""
from __future__ import annotations

import base64
import csv
import datetime as dt
import io
import json
import re
import sqlite3
import threading
from pathlib import Path

from . import collect as collect_backend
from . import settings as surface_settings

try:
    import requests
except ImportError:  # pragma: no cover - requirements.txt includes requests
    requests = None

try:
    import urllib3
except ImportError:  # pragma: no cover
    urllib3 = None


GET_CREDENTIAL_URL = "https://login.microsoftonline.com/common/GetCredentialType"
AUTHORIZE_URL = (
    "https://login.microsoftonline.com/common/oauth2/v2.0/authorize"
    "?client_id=4765445b-32c6-49b0-83e6-1d93765276ca"
    "&response_type=code"
    "&redirect_uri=https%3A%2F%2Fwww.office.com%2Flandingv2"
    "&response_mode=form_post"
    "&scope=openid%20profile%20https%3A%2F%2Fwww.office.com%2Fv2%2FOfficeHome.All"
    "&state=1&prompt=none"
)
GRAPH_BASE = "https://graph.microsoft.com/v1.0"
DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)

DEFAULT_DELAY = 1.0
MAX_DELAY = 30.0
MAX_ATTEMPTS = 3
MAX_CONSECUTIVE_THROTTLES = 8
MAX_LOG_LINES = 500
WRITE_BATCH = 25
MAX_PAGE = 500

SCTX_RE = re.compile(r'"sCtx":"([^"]+)"')
LEGACY_CTX_RE = re.compile(r"reprocess\?ctx=([a-zA-Z0-9_\-]+)")

IF_EXISTS = {
    -1: "Unknown",
    0: "Exists",
    1: "NotExist",
    2: "Throttled",
    4: "Error",
    5: "ExistsInOtherMicrosoftIDP",
    6: "ExistsBothIDPs",
    8: "ExistsInAcma",
}
THROTTLE_STATUS = {0: "NotThrottled", 1: "AadThrottled", 2: "MsaThrottled"}
DOMAIN_TYPE = {
    1: "Unknown",
    2: "Consumer",
    3: "Managed",
    4: "Federated",
    5: "CloudFederated",
}
CREDENTIAL_TYPE = {
    0: "None",
    1: "Password",
    2: "RemoteNGC",
    3: "OneTimeCode",
    4: "Federation",
    5: "CloudFederation",
    6: "OtherMicrosoftIdpFederation",
    7: "Fido",
    8: "GitHub",
    9: "PublicIdentifierCode",
    10: "LinkedIn",
    11: "RemoteLogin",
    12: "Google",
    13: "AccessPass",
    14: "Facebook",
    15: "Certificate",
    16: "OfflineAccount",
    18: "QrCodePin",
    1000: "NoPreferredCredential",
}
REMOTE_NGC_TYPE = {1: "PushNotification", 3: "ListSessions"}

_TABLE = "AuthEnrichment"
_COLUMNS = [
    "key", "object_id", "upn", "display_name", "user_type",
    "account_enabled", "synced", "collected_at", "source", "if_exists",
    "if_exists_label", "throttle_status", "throttle_label", "preferred",
    "preferred_label", "has_password", "remote_ngc", "fido_count",
    "domain_type", "domain_type_label", "desktop_sso",
    "tenant_user_id_label", "tenant_boilerplate", "kmsi_disabled",
    "signup_disallowed", "error", "raw_json",
]
_INT_COLUMNS = {
    "if_exists", "throttle_status", "preferred", "fido_count", "domain_type",
}
_BOOL_COLUMNS = {
    "account_enabled", "synced", "has_password",
    "desktop_sso", "kmsi_disabled", "signup_disallowed",
}

_SCHEMA = """
CREATE TABLE IF NOT EXISTS "AuthEnrichment" (
    "key" TEXT NOT NULL,
    "object_id" TEXT,
    "upn" TEXT,
    "display_name" TEXT,
    "user_type" TEXT,
    "account_enabled" INTEGER,
    "synced" INTEGER,
    "collected_at" TEXT,
    "source" TEXT,
    "if_exists" INTEGER,
    "if_exists_label" TEXT,
    "throttle_status" INTEGER,
    "throttle_label" TEXT,
    "preferred" INTEGER,
    "preferred_label" TEXT,
    "has_password" INTEGER,
    "remote_ngc" TEXT,
    "fido_count" INTEGER,
    "domain_type" INTEGER,
    "domain_type_label" TEXT,
    "desktop_sso" INTEGER,
    "tenant_user_id_label" TEXT,
    "tenant_boilerplate" TEXT,
    "kmsi_disabled" INTEGER,
    "signup_disallowed" INTEGER,
    "error" TEXT,
    "raw_json" TEXT,
    PRIMARY KEY ("key")
)
"""

_LOCK = threading.RLock()
_STOP = threading.Event()
_THREAD = None
_JOB = {
    "status": "idle",
    "db": "",
    "scope": "",
    "total": 0,
    "processed": 0,
    "throttled": 0,
    "errors": 0,
    "delay": DEFAULT_DELAY,
    "skip_ngc": True,
    "graph_self": None,
    "cba": None,
    "desktop_sso": None,
    "started_at": "",
    "finished_at": "",
    "message": "",
    "error": "",
    "persist_error": "",
    "log": [],
    "rows": [],
    "loaded_from_db": False,
}


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def _as_int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _as_bool(value):
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes", "on", "enabled")


def _text(value) -> str:
    return "" if value is None else str(value)


def _cred_flag(creds: dict, bool_key: str, params_key: str) -> bool:
    """CredSpy's credential-flag rule.

    An explicit boolean in the response is authoritative.  The params object
    is only a fallback when the server did not send the boolean, so a
    tenant-wide CBA/RemoteNGC/FIDO params block cannot flip every user on.
    """
    if bool_key in creds and isinstance(creds.get(bool_key), bool):
        return bool(creds[bool_key])
    return bool(creds.get(params_key))


def _log(line: str) -> None:
    text = str(line or "").rstrip()
    if not text:
        return
    with _LOCK:
        _JOB["log"].append(text)
        if len(_JOB["log"]) > MAX_LOG_LINES:
            del _JOB["log"][:len(_JOB["log"]) - MAX_LOG_LINES]


def get_status() -> dict:
    """Return job status without the row payload (use get_results for rows)."""
    with _LOCK:
        out = {key: value for key, value in _JOB.items() if key != "rows"}
        out["log"] = list(_JOB["log"])
        out["results"] = len(_JOB["rows"])
        return out


def _target_text(target: dict) -> str:
    return " ".join(str(target.get(key) or "") for key in (
        "upn", "display_name", "object_id", "user_type", "if_exists_label",
        "throttle_label", "preferred_label", "remote_ngc", "source", "error",
        "tenant_user_id_label",
    )).casefold()


def _filtered_rows(query: str = "") -> list[dict]:
    with _LOCK:
        rows = list(_JOB["rows"])
    needle = str(query or "").strip().casefold()
    if not needle:
        return rows
    return [row for row in rows if needle in _target_text(row)]


def _sort_value(row: dict, field: str):
    value = row.get(field)
    if value is None or value == "":
        return (1, 0)
    if isinstance(value, bool):
        return (0, int(value))
    if isinstance(value, (int, float)):
        return (0, float(value))
    return (0, str(value).casefold())


def _sorted_rows(rows: list[dict], sort: str = "", desc: bool = False) -> list[dict]:
    field = str(sort or "").strip()
    if not field or field == "raw_json" or field not in _COLUMNS:
        return rows
    return sorted(rows, key=lambda row: _sort_value(row, field),
                  reverse=bool(desc))


def all_rows(limit: int | None = None) -> list[dict]:
    """Snapshot of current enrichment rows without the large raw JSON blobs."""
    with _LOCK:
        rows = list(_JOB["rows"] if limit is None else _JOB["rows"][:limit])
    return [{key: value for key, value in row.items() if key != "raw_json"}
            for row in rows]


def get_results(query: str = "", start: int = 0, stop: int = 100,
                sort: str = "", desc: bool = False) -> dict:
    """Return a page of current enrichment rows."""
    rows = _sorted_rows(_filtered_rows(query), sort, desc)
    total = len(rows)
    try:
        start = max(0, int(start))
    except (TypeError, ValueError):
        start = 0
    try:
        stop = int(stop)
    except (TypeError, ValueError):
        stop = start + 100
    if stop <= start:
        stop = start + 100
    stop = min(total, start + MAX_PAGE)
    page = [
        {key: value for key, value in row.items() if key != "raw_json"}
        for row in rows[start:stop]
    ]
    return {"total": total, "start": start, "stop": stop, "rows": page}


def csv_text(query: str = "", sort: str = "", desc: bool = False) -> str:
    """Return all matching enrichment rows as CSV (including raw JSON)."""
    rows = _sorted_rows(_filtered_rows(query), sort, desc)
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(_COLUMNS)
    for row in rows:
        writer.writerow([row.get(column, "") for column in _COLUMNS])
    return buffer.getvalue()


def defaults() -> dict:
    """Current analysis database, with a fallback to data/databases."""
    from .state import SERVE_STATE

    db_path = SERVE_STATE.get("db_path") or ""
    directory = collect_backend.DEFAULT_DATA_DIR
    databases = []
    try:
        for path in sorted(directory.glob("*.db")):
            if path.is_file():
                databases.append({"name": path.name, "path": str(path.resolve())})
    except OSError:
        pass
    if not db_path and databases:
        db_path = databases[0]["path"]
    return {
        "db": str(db_path or ""),
        "directory": str(directory.resolve()),
        "databases": databases,
    }


def load(db_path: str = "") -> dict:
    """Load persisted AuthEnrichment rows into the live status.

    Called when the analysis database changes so the Authentication tab can
    render the enrichment results that were written by a previous run.
    """
    with _LOCK:
        if (_JOB["status"] in ("running", "stopping")
                or (_THREAD is not None and _THREAD.is_alive())):
            return get_status()

    path = Path(db_path or "").expanduser()
    if not path.is_absolute():
        path = (Path.cwd() / path).resolve()

    rows = []
    cba = None
    desktop_sso = None
    loaded_table = False
    if path.is_file():
        try:
            conn = _connect(path, write=False)
        except sqlite3.Error:
            conn = None
        if conn is not None:
            try:
                cur = conn.execute('SELECT * FROM "AuthEnrichment" ORDER BY upn, key')
                columns = [str(item[0]) for item in cur.description or []]
                loaded_table = True
                for values in cur.fetchall():
                    raw = dict(zip(columns, values))
                    row = {}
                    for column in _COLUMNS:
                        value = raw.get(column)
                        if column in _BOOL_COLUMNS:
                            value = None if value is None else bool(value)
                        elif column in _INT_COLUMNS:
                            value = _as_int(value)
                        elif value is None:
                            value = ""
                        row[column] = value
                    rows.append(row)

                    raw_text = row.get("raw_json") or ""
                    if not raw_text or (cba is not None and desktop_sso is not None):
                        continue
                    try:
                        data = json.loads(raw_text)
                    except (TypeError, ValueError):
                        continue
                    if not isinstance(data, dict):
                        continue
                    sample_upn = row.get("upn") or row.get("object_id") or ""
                    if cba is None and isinstance(data.get("Credentials"), dict):
                        cba = _cba_observation(data, sample_upn)
                    if desktop_sso is None and isinstance(
                            data.get("EstsProperties"), dict):
                        desktop_sso = _desktop_sso_observation(data, sample_upn)
            except sqlite3.Error:
                pass
            finally:
                conn.close()

    log = []
    if loaded_table:
        log.append(f"Loaded {len(rows)} enrichment row(s) from database")
    with _LOCK:
        _JOB.update({
            "status": "idle",
            "db": str(path) if path else "",
            "scope": "all",
            "total": len(rows),
            "processed": len(rows),
            "throttled": 0,
            "errors": sum(1 for row in rows if row.get("error")),
            "delay": DEFAULT_DELAY,
            "skip_ngc": True,
            "graph_self": None,
            "cba": cba,
            "desktop_sso": desktop_sso,
            "started_at": "",
            "finished_at": "",
            "message": (f"Loaded {len(rows)} enrichment row(s) from database"
                        if loaded_table else ""),
            "error": "",
            "persist_error": "",
            "log": log,
            "rows": rows,
            "loaded_from_db": bool(loaded_table),
        })
    return get_status()


def start(db_path: str = "", scope: str = "all", users="",
          delay: float = DEFAULT_DELAY, skip_ngc: bool = True,
          graph_self: bool = True) -> dict:
    """Start a background enrichment job; only one may run at a time."""
    global _THREAD
    if requests is None:
        raise RuntimeError(
            "the requests package is required for authentication enrichment; "
            "install requirements.txt")

    with _LOCK:
        if _JOB["status"] in ("running", "stopping"):
            raise RuntimeError("an authentication enrichment is already running")
        if _THREAD is not None and _THREAD.is_alive():
            raise RuntimeError("an authentication enrichment is already running")

    path = Path(db_path or "").expanduser()
    if not path.is_absolute():
        path = (Path.cwd() / path).resolve()
    if not path.exists():
        raise ValueError(f"database not found: {path}")
    if not path.is_file():
        raise ValueError(f"not a file: {path}")

    try:
        delay = float(delay)
    except (TypeError, ValueError):
        delay = DEFAULT_DELAY
    delay = max(0.0, min(MAX_DELAY, delay))
    scope = "list" if str(scope or "").strip().lower() in (
        "list", "users", "subset") else "all"
    users_text = (users if isinstance(users, str)
                  else "\n".join(str(item) for item in (users or [])))

    targets = _targets(path, scope, users_text)
    if not targets:
        raise ValueError("no users selected")

    try:
        conn = _connect(path, write=True)
        try:
            _ensure_schema(conn)
        finally:
            conn.close()
    except sqlite3.Error as exc:
        raise ValueError(
            f"database is not writable for enrichment: {path} ({exc})") from exc

    with _LOCK:
        _STOP.clear()
        _JOB.update({
            "status": "running",
            "db": str(path),
            "scope": scope,
            "total": len(targets),
            "processed": 0,
            "throttled": 0,
            "errors": 0,
            "delay": delay,
            "skip_ngc": bool(skip_ngc),
            "graph_self": None,
            "cba": None,
            "desktop_sso": None,
            "started_at": _now(),
            "finished_at": "",
            "message": "Starting enrichment...",
            "error": "",
            "persist_error": "",
            "log": [],
            "rows": [],
            "loaded_from_db": False,
        })

    thread = threading.Thread(
        target=_run,
        args=(path, targets, delay, bool(skip_ngc), bool(graph_self)),
        daemon=True,
        name="enrich-auth",
    )
    _THREAD = thread
    thread.start()
    return get_status()


def stop() -> dict:
    """Request that the running job stop after the in-flight request."""
    _STOP.set()
    with _LOCK:
        if _JOB["status"] == "running":
            _JOB["status"] = "stopping"
            _JOB["message"] = "Stopping..."
    return get_status()


def _connect(path: Path, write: bool = False) -> sqlite3.Connection:
    if write:
        conn = sqlite3.connect(str(path), timeout=10)
    else:
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=10)
    conn.execute("PRAGMA busy_timeout=5000")
    return conn


def _ensure_schema(conn: sqlite3.Connection) -> None:
    conn.execute(_SCHEMA)
    try:
        columns = {
            str(row[1])
            for row in conn.execute('PRAGMA table_info("AuthEnrichment")')
        }
        if "has_certificate" in columns:
            # Older enrichment runs stored a per-user cert flag.  CBA is a
            # tenant policy capability, so drop the misleading column when the
            # SQLite version supports it; old values are not used by the UI.
            conn.execute(
                'ALTER TABLE "AuthEnrichment" DROP COLUMN "has_certificate"')
    except sqlite3.Error:
        pass
    conn.commit()


def _db_users(path: Path) -> list[dict]:
    """Load just enough Users context for selection and display."""
    try:
        conn = _connect(path, write=False)
    except sqlite3.Error:
        return []
    try:
        columns = {
            str(row[1]) for row in conn.execute('PRAGMA table_info("Users")')
        }
        if not {"objectId", "userPrincipalName", "displayName"} <= columns:
            return []
        selected = ["objectId", "userPrincipalName", "displayName"]
        for name in ("userType", "accountEnabled", "dirSyncEnabled",
                     "onPremisesSecurityIdentifier"):
            if name in columns:
                selected.append(name)
        sql = "SELECT " + ", ".join(f'"{name}"' for name in selected) + ' FROM "Users"'
        rows = []
        for row in conn.execute(sql):
            rec = dict(zip(selected, row))
            object_id = _text(rec.get("objectId"))
            upn = _text(rec.get("userPrincipalName"))
            if not (object_id or upn):
                continue
            synced = bool(_as_bool(rec.get("dirSyncEnabled"))) or bool(
                rec.get("onPremisesSecurityIdentifier"))
            rows.append({
                "object_id": object_id,
                "upn": upn,
                "display_name": _text(rec.get("displayName")),
                "user_type": _text(rec.get("userType")),
                "account_enabled": _as_bool(rec.get("accountEnabled")),
                "synced": synced,
            })
        return rows
    except sqlite3.Error:
        return []
    finally:
        conn.close()


def _target_from_row(row: dict) -> dict:
    upn = row.get("upn") or ""
    object_id = row.get("object_id") or ""
    key = object_id or upn.casefold()
    return {
        "key": key,
        "object_id": object_id,
        "upn": upn,
        "display_name": row.get("display_name") or "",
        "user_type": row.get("user_type") or "",
        "account_enabled": row.get("account_enabled"),
        "synced": bool(row.get("synced")),
    }


def _all_targets(rows: list[dict]) -> list[dict]:
    users = [_target_from_row(row) for row in rows if row.get("upn")]
    users.sort(key=lambda item: item["upn"].casefold())
    return users


def _list_targets(rows: list[dict], text: str) -> list[dict]:
    by_oid = {
        str(row.get("object_id") or "").casefold(): row
        for row in rows if row.get("object_id")
    }
    by_upn = {
        str(row.get("upn") or "").casefold(): row
        for row in rows if row.get("upn")
    }
    targets = []
    seen = set()
    for line in str(text or "").splitlines():
        entry = line.strip()
        if not entry or entry.startswith("#"):
            continue
        if entry.casefold() in by_oid:
            target = _target_from_row(by_oid[entry.casefold()])
        else:
            row = by_upn.get(entry.casefold())
            if row is not None:
                target = _target_from_row(row)
            elif "@" in entry:
                target = _target_from_row({"upn": entry})
            else:
                # An object id that is not in the database cannot be queried by
                # GetCredentialType (it needs a sign-in name).
                continue
        if not target["upn"] or target["key"] in seen:
            continue
        seen.add(target["key"])
        targets.append(target)
    return targets


def _targets(path: Path, scope: str, users_text: str) -> list[dict]:
    rows = _db_users(path)
    if scope == "list":
        return _list_targets(rows, users_text)
    return _all_targets(rows)


def _parse(data: dict) -> dict:
    creds = data.get("Credentials")
    if not isinstance(creds, dict):
        creds = {}
    ests = data.get("EstsProperties")
    if not isinstance(ests, dict):
        ests = {}
    ngc = creds.get("RemoteNgcParams")
    if not isinstance(ngc, dict):
        ngc = {}
    fido = creds.get("FidoParams")
    if not isinstance(fido, dict):
        fido = {}
    branding = ests.get("UserTenantBranding") or data.get("UserTenantBranding") or {}
    if isinstance(branding, list):
        branding = next(
            (item for item in branding if isinstance(item, dict)), {})
    if not isinstance(branding, dict):
        branding = {}

    if_exists = _as_int(data.get("IfExistsResult"))
    throttle = _as_int(data.get("ThrottleStatus"))
    preferred = _as_int(creds.get("PrefCredential"))
    domain_type = _as_int(ests.get("DomainType"))
    remote = _cred_flag(creds, "HasRemoteNGC", "RemoteNgcParams")
    remote_type = _as_int(ngc.get("DefaultType"))
    has_fido = _cred_flag(creds, "HasFido", "FidoParams")
    allow_list = fido.get("AllowList") if isinstance(fido, dict) else None
    fido_count = len(allow_list) if isinstance(allow_list, list) else 0
    if not has_fido:
        fido_count = 0
    has_password = (
        _as_bool(creds.get("HasPassword"))
        if "HasPassword" in creds else None
    )

    return {
        "if_exists": if_exists,
        "if_exists_label": IF_EXISTS.get(
            if_exists, "" if if_exists is None else str(if_exists)),
        "throttle_status": throttle,
        "throttle_label": THROTTLE_STATUS.get(
            throttle, "" if throttle is None else str(throttle)),
        "preferred": preferred,
        "preferred_label": CREDENTIAL_TYPE.get(
            preferred, "" if preferred is None else str(preferred)),
        "has_password": has_password,
        "remote_ngc": (
            REMOTE_NGC_TYPE.get(remote_type, "Yes") if remote else ""),
        "fido_count": fido_count,
        "domain_type": domain_type,
        "domain_type_label": DOMAIN_TYPE.get(
            domain_type, "" if domain_type is None else str(domain_type)),
        "desktop_sso": _as_bool(ests.get("DesktopSsoEnabled")),
        "tenant_user_id_label": _text(
            branding.get("UserIdLabel") or ests.get("UserIdLabel")),
        "tenant_boilerplate": _text(
            branding.get("BoilerPlateText") or branding.get("BoilerplateText")),
        "kmsi_disabled": _as_bool(branding.get("KeepMeSignedInDisabled")),
        "signup_disallowed": _as_bool(data.get("IsSignupDisallowed")),
        "raw_json": json.dumps(data, sort_keys=True, separators=(",", ":")),
    }


def _cba_observation(data: dict, upn: str) -> dict:
    """Summarize the tenant-level CBA signal from a GetCredentialType response.

    CBA is an authentication-methods policy capability, not a per-user
    certificate registration.  The unauthenticated endpoint can therefore only
    tell us whether CBA is enabled for the tenant/domain; group targeting is
    enforced later, during authentication.
    """
    creds = data.get("Credentials")
    if not isinstance(creds, dict):
        creds = {}
    explicit = creds.get("HasCertAuth")
    params = creds.get("CertAuthParams")
    has_cert_auth = explicit if isinstance(explicit, bool) else None
    has_cert_params = bool(params)
    return {
        "checked": True,
        "enabled": bool(_cred_flag(creds, "HasCertAuth", "CertAuthParams")),
        "observed": bool(has_cert_auth) or has_cert_params,
        "has_cert_auth": has_cert_auth,
        "has_cert_params": has_cert_params,
        "preferred": _as_int(creds.get("PrefCredential")),
        "sample_upn": upn,
        "checked_at": _now(),
    }


def _desktop_sso_observation(data: dict, upn: str) -> dict:
    """Tenant/domain-level Desktop SSO signal from EstsProperties."""
    ests = data.get("EstsProperties")
    if not isinstance(ests, dict):
        ests = {}
    return {
        "checked": True,
        "enabled": _as_bool(ests.get("DesktopSsoEnabled")),
        "sample_upn": upn,
        "checked_at": _now(),
    }


def _is_throttled(data: dict) -> bool:
    if _as_int(data.get("IfExistsResult")) == 2:
        return True
    return (_as_int(data.get("ThrottleStatus")) or 0) != 0


def _session():
    settings = surface_settings.load_settings()
    proxy = settings.get("proxy") or {}
    proxies = None
    verify = True
    if proxy.get("enabled"):
        if surface_settings.is_socks(proxy):
            try:
                import socks  # noqa: F401 - requests needs PySocks for SOCKS
            except ImportError as exc:
                raise RuntimeError(
                    "SOCKS proxy requires PySocks; install requirements.txt"
                ) from exc
        proxies = surface_settings.proxy_dict(proxy)
        verify = not bool(proxy.get("insecure_tls"))
    user_agent = (
        surface_settings.effective_user_agent("collect") or DEFAULT_USER_AGENT)
    session = requests.Session()
    session.headers.update({
        "User-Agent": user_agent,
        "Accept": "application/json, text/plain, */*",
        "Accept-Language": "en-US,en;q=0.9",
        "Origin": "https://login.microsoftonline.com",
        "Referer": "https://login.microsoftonline.com/",
    })
    if proxies:
        session.proxies.update(proxies)
    session.verify = verify
    if not verify and urllib3 is not None:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    return session


def _fetch_ctx(session) -> str:
    try:
        response = session.get(
            AUTHORIZE_URL,
            cookies={"AADSSO": "NA|NoExtension"},
            allow_redirects=False,
            timeout=20,
        )
    except requests.RequestException:
        return ""
    body = (response.text or "").replace("\\u0026", "&")
    for pattern in (SCTX_RE, LEGACY_CTX_RE):
        match = pattern.search(body)
        if match:
            return match.group(1)
    return ""


def _query(session, upn: str, ctx: str, skip_ngc: bool):
    payload = {
        "username": upn,
        "isOtherIdpSupported": True,
        "checkPhones": False,
        "isRemoteNGCSupported": not skip_ngc,
        "isCookieBannerShown": False,
        "isFidoSupported": True,
        "country": "US",
        "forceotclogin": False,
        "isExternalFederationDisallowed": False,
        "isRemoteConnectSupported": False,
        "federationFlags": 0,
        "isSignup": False,
        "isAccessPassSupported": True,
        "isQrCodePinSupported": True,
    }
    if ctx:
        payload["originalRequest"] = ctx
    response = session.post(
        f"{GET_CREDENTIAL_URL}?mkt=en-US",
        json=payload,
        headers={"Content-Type": "application/json"},
        timeout=20,
    )
    try:
        data = response.json()
    except ValueError:
        data = None
    return data, response.status_code, response.headers


def _retry_after(headers) -> float:
    raw = ""
    try:
        raw = str(headers.get("Retry-After") or "").strip()
    except AttributeError:
        return 0.0
    if not raw:
        return 0.0
    try:
        return max(1.0, min(300.0, float(raw)))
    except ValueError:
        pass
    try:
        when = dt.datetime.strptime(raw, "%a, %d %b %Y %H:%M:%S %Z")
        when = when.replace(tzinfo=dt.timezone.utc)
        return max(1.0, min(300.0, (when - dt.datetime.now(dt.timezone.utc)).total_seconds()))
    except ValueError:
        return 0.0


def _backoff(attempt: int) -> float:
    return min(300.0, 5.0 * (2 ** max(0, attempt - 1)))


def _sleep_backoff(attempt: int) -> None:
    _STOP.wait(_backoff(attempt))


def _base_row(target: dict) -> dict:
    return {
        "key": target["key"],
        "object_id": target["object_id"],
        "upn": target["upn"],
        "display_name": target["display_name"],
        "user_type": target["user_type"],
        "account_enabled": target["account_enabled"],
        "synced": target["synced"],
        "collected_at": _now(),
        "source": "unauthenticated",
        "if_exists": None,
        "if_exists_label": "",
        "throttle_status": None,
        "throttle_label": "",
        "preferred": None,
        "preferred_label": "",
        "has_password": None,
        "remote_ngc": "",
        "fido_count": None,
        "domain_type": None,
        "domain_type_label": "",
        "desktop_sso": None,
        "tenant_user_id_label": "",
        "tenant_boilerplate": "",
        "kmsi_disabled": None,
        "signup_disallowed": None,
        "error": "",
        "raw_json": "",
    }


def _enrich_one(session, target: dict, ctx: str, skip_ngc: bool):
    row = _base_row(target)
    last_error = ""
    throttled = False

    for attempt in range(1, MAX_ATTEMPTS + 1):
        if _STOP.is_set():
            row["error"] = "stopped"
            return row, {"throttled": throttled, "error": row["error"]}
        try:
            data, status, headers = _query(
                session, target["upn"], ctx, skip_ngc)
        except Exception as exc:  # requests/JSON errors are per-user failures
            last_error = f"request failed: {exc}"
            if attempt < MAX_ATTEMPTS:
                _sleep_backoff(attempt)
                continue
            row["error"] = last_error
            return row, {"throttled": throttled, "error": last_error}

        if status == 429:
            throttled = True
            wait = _retry_after(headers) or _backoff(attempt)
            _log(f"HTTP 429 for {target['upn']}; waiting {wait:.0f}s")
            _STOP.wait(wait)
            last_error = "HTTP 429 (throttled)"
            continue
        if status >= 500:
            last_error = f"HTTP {status}"
            if attempt < MAX_ATTEMPTS:
                _sleep_backoff(attempt)
                continue
            row["error"] = last_error
            return row, {"throttled": throttled, "error": last_error}
        if status != 200:
            row["error"] = f"HTTP {status}"
            return row, {"throttled": throttled, "error": row["error"]}
        if not isinstance(data, dict):
            last_error = "invalid JSON response"
            if attempt < MAX_ATTEMPTS:
                _sleep_backoff(attempt)
                continue
            row["error"] = last_error
            return row, {"throttled": throttled, "error": last_error}

        row.update(_parse(data))
        row["source"] = "unauthenticated"
        if _is_throttled(data):
            throttled = True
            label = row.get("throttle_label") or row.get(
                "if_exists_label") or "Throttled"
            if attempt < MAX_ATTEMPTS:
                _log(f"throttled for {target['upn']} ({label}); backing off")
                _sleep_backoff(attempt)
                continue
            row["error"] = f"throttled ({label})"
            return row, {"throttled": True, "error": row["error"]}

        row["error"] = ""
        return row, {"throttled": throttled, "error": ""}

    row["error"] = last_error or "throttled"
    return row, {"throttled": throttled, "error": row["error"]}


def _jwt_claims(token: str) -> dict:
    try:
        parts = str(token or "").split(".")
        if len(parts) < 2:
            return {}
        payload = parts[1] + "=" * (-len(parts[1]) % 4)
        return json.loads(base64.urlsafe_b64decode(payload).decode("utf-8"))
    except (ValueError, TypeError, UnicodeDecodeError):
        return {}


def _is_graph_audience(aud) -> bool:
    values = aud if isinstance(aud, list) else [aud]
    for value in values:
        text = str(value or "").rstrip("/").lower()
        if text in (
                "https://graph.microsoft.com",
                "00000003-0000-0000-c000-000000000000"):
            return True
    return False


def _graph_get(session, url: str, params: dict | None = None) -> dict:
    try:
        response = session.get(url, params=params, timeout=20)
    except requests.RequestException as exc:
        return {"status": 0, "error": str(exc)}
    try:
        body = response.json()
    except ValueError:
        body = (response.text or "")[:1000]
    if response.status_code == 200:
        return {"status": 200, "data": body}
    return {
        "status": response.status_code,
        "error": body if isinstance(body, str) else json.dumps(body)[:1000],
    }


def _graph_self() -> dict:
    """Best-effort view of the selected token owner's own Graph data."""
    status = collect_backend.get_auth_status(enrich=False)
    tokens = status.get("tokens") or []
    active_id = status.get("active_id") or ""
    token = next((item for item in tokens
                  if item.get("id") == active_id
                  and item.get("has_access_token")), None)
    if token is None:
        token = next((item for item in tokens
                      if item.get("has_access_token")), None)
    if token is None:
        return {
            "status": "skipped",
            "message": "no saved Graph access token; add one in Tokens",
        }
    try:
        secrets = collect_backend.get_token_secrets(token.get("id") or "")
    except Exception as exc:
        return {"status": "error", "error": f"could not read token: {exc}"}
    access = _text(secrets.get("access_token"))
    if not access:
        return {"status": "skipped", "message": "selected token has no access token"}

    claims = _jwt_claims(access)
    audience = claims.get("aud")
    if not _is_graph_audience(audience):
        return {
            "status": "skipped",
            "message": f"selected access token audience is {audience!r}, not Microsoft Graph",
        }
    upn = _text(claims.get("upn") or claims.get("unique_name")
                or (token.get("principal") or {}).get("upn"))
    user_id = _text(claims.get("oid"))

    session = _session()
    session.headers.pop("Origin", None)
    session.headers.pop("Referer", None)
    session.headers["Authorization"] = f"Bearer {access}"
    session.headers["Accept"] = "application/json"

    select = (
        "id,userPrincipalName,displayName,userType,accountEnabled,"
        "onPremisesSyncEnabled,onPremisesLastSyncDateTime,assignedPlans"
    )
    me = _graph_get(session, f"{GRAPH_BASE}/me", {"$select": select})
    if me.get("status") == 400:
        me = _graph_get(session, f"{GRAPH_BASE}/me")
    methods = _graph_get(session, f"{GRAPH_BASE}/me/authentication/methods")
    sign_ins = {"status": None, "error": "no user id"}
    if user_id:
        sign_ins = _graph_get(
            session,
            f"{GRAPH_BASE}/auditLogs/signIns",
            {"$filter": f"userId eq '{user_id}'", "$top": 10},
        )

    if me.get("status") == 200:
        overall = "ok" if methods.get("status") == 200 else "partial"
    elif me.get("status") in (401, 403):
        overall = "error"
    else:
        overall = "error"
    result = {
        "status": overall,
        "token_id": token.get("id") or "",
        "upn": upn,
        "audience": audience,
        "me": me,
        "methods": methods,
        "signIns": sign_ins,
    }
    if me.get("status") != 200:
        result["error"] = me.get("error") or f"Graph /me returned {me.get('status')}"
    return result


def _persist(conn: sqlite3.Connection, rows: list[dict]) -> None:
    if not conn or not rows:
        return
    columns = _COLUMNS
    placeholders = ", ".join("?" for _ in columns)
    sql = (
        f'INSERT OR REPLACE INTO "{_TABLE}" '
        f'({", ".join(chr(34) + column + chr(34) for column in columns)}) '
        f"VALUES ({placeholders})"
    )
    values = []
    for row in rows:
        record = []
        for column in columns:
            value = row.get(column)
            if column in _BOOL_COLUMNS:
                value = None if value is None else int(bool(value))
            elif column in _INT_COLUMNS:
                value = _as_int(value)
            elif value is not None and not isinstance(value, (str, int, float)):
                value = str(value)
            record.append(value)
        values.append(tuple(record))
    conn.executemany(sql, values)
    conn.commit()


def _run(path: Path, targets: list[dict], delay: float, skip_ngc: bool,
         graph_self: bool) -> None:
    conn = None
    pending = []
    stopped = False
    fatal_error = ""
    try:
        _log(f"Loaded {len(targets)} user(s) from {path}")
        if graph_self:
            try:
                graph_result = _graph_self()
            except Exception as exc:  # noqa: BLE001 - optional enrichment
                graph_result = {"status": "error", "error": str(exc)}
            with _LOCK:
                _JOB["graph_self"] = graph_result
            _log(f"Graph self check: {graph_result.get('status') or 'unknown'}")

        conn = _connect(path, write=True)
        _ensure_schema(conn)
        session = _session()
        ctx = ""
        try:
            ctx = _fetch_ctx(session)
        except Exception as exc:  # noqa: BLE001 - session context is optional
            _log(f"session context unavailable: {exc}")
        if not ctx:
            _log("warning: no sCtx from the authorize page; continuing")

        processed = 0
        throttled = 0
        errors = 0
        consecutive = 0
        persist_error = ""
        cba_checked = False
        cba_samples = 0

        for index, target in enumerate(targets, 1):
            if _STOP.is_set():
                stopped = True
                break
            if index > 1 and delay > 0 and _STOP.wait(delay):
                stopped = True
                break

            row, info = _enrich_one(session, target, ctx, skip_ngc)
            processed = index
            if info.get("throttled"):
                throttled += 1
            if info.get("throttled") and info.get("error"):
                consecutive += 1
            else:
                consecutive = 0
            if info.get("error") and not info.get("throttled"):
                errors += 1

            if not cba_checked and not info.get("error"):
                try:
                    raw = json.loads(row.get("raw_json") or "{}")
                except (TypeError, ValueError):
                    raw = {}
                if isinstance(raw, dict) and isinstance(
                        raw.get("Credentials"), dict):
                    sample_upn = row.get("upn") or row.get("object_id") or ""
                    observation = _cba_observation(raw, sample_upn)
                    desktop_sso = _desktop_sso_observation(raw, sample_upn)
                    with _LOCK:
                        _JOB["cba"] = observation
                        _JOB["desktop_sso"] = desktop_sso
                    if observation.get("enabled") or observation.get("observed"):
                        cba_checked = True
                        _log("Tenant CBA: " + (
                            "enabled" if observation.get("enabled")
                            else "observed"))
                    else:
                        cba_samples += 1
                        if cba_samples >= 3:
                            cba_checked = True
                            _log("Tenant CBA: not observed")

            with _LOCK:
                _JOB["rows"].append(row)
            pending.append(row)
            if len(pending) >= WRITE_BATCH:
                try:
                    _persist(conn, pending)
                    pending = []
                except sqlite3.Error as exc:
                    persist_error = f"could not write enrichment rows: {exc}"
                    _log(f"warning: {persist_error}")
                    pending = []

            summary = " · ".join(part for part in (
                row.get("if_exists_label"),
                f"pref {row['preferred_label']}" if row.get("preferred_label") else "",
                f"FIDO {row['fido_count']}" if row.get("fido_count") else "",
                f"NGC {row['remote_ngc']}" if row.get("remote_ngc") else "",
                f"error {row['error']}" if row.get("error") else "",
            ) if part)
            _log(f"[{index}/{len(targets)}] "
                 f"{row.get('upn') or row.get('object_id')} — {summary or 'no data'}")

            with _LOCK:
                _JOB.update({
                    "processed": processed,
                    "throttled": throttled,
                    "errors": errors,
                    "persist_error": persist_error,
                    "message": f"Queried {processed} of {len(targets)}",
                })

            if consecutive >= MAX_CONSECUTIVE_THROTTLES:
                fatal_error = (
                    f"stopped after {consecutive} consecutive throttled lookups; "
                    "retry later or increase the delay")
                _log(f"error: {fatal_error}")
                stopped = True
                break

        if pending:
            try:
                _persist(conn, pending)
            except sqlite3.Error as exc:
                persist_error = f"could not write enrichment rows: {exc}"
                _log(f"warning: {persist_error}")

        with _LOCK:
            _JOB.update({
                "processed": processed,
                "throttled": throttled,
                "errors": errors,
                "persist_error": persist_error,
                "status": "error" if fatal_error else (
                    "stopped" if stopped else "done"),
                "error": fatal_error,
                "message": fatal_error or (
                    "Stopped" if stopped else
                    f"Completed {processed} user(s)"),
                "finished_at": _now(),
            })
    except Exception as exc:  # noqa: BLE001 - surfaced in the Collect tab
        with _LOCK:
            _JOB.update({
                "status": "error",
                "error": str(exc),
                "message": "Enrichment failed",
                "finished_at": _now(),
            })
        _log(f"error: {exc}")
    finally:
        if conn is not None:
            try:
                conn.close()
            except sqlite3.Error:
                pass
        with _LOCK:
            if _JOB["status"] in ("running", "stopping"):
                _JOB["status"] = "stopped"
                _JOB["finished_at"] = _now()
