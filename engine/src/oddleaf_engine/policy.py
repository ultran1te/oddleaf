"""Optional deployment policy loaded from ODDLEAF_POLICY_PATH or an explicit path.

Staff exceptions require a verified identity, an enabled scoped rule and active policy.
"""

from __future__ import annotations

import ipaddress
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

AllowedStaffContext = Literal["office_only", "familiar_client", "any_authenticated"]
PolicyMode = Literal["observe", "active"]


@dataclass(frozen=True)
class IdentityStaffRule:
    """Explicit source-, service-, and namespace-bound staff triage rule.

    Policy default is observation-only: an admin must explicitly enable a scoped rule
    per `(source_id, service, namespace, role)` and require `authentication_confirmed == True`.
    """

    id: str
    name: str
    source_id: str
    service: str
    namespace: str
    role: str
    allowed_context: AllowedStaffContext = "familiar_client"
    require_auth_confirmed: bool = True
    enabled: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "source_id": self.source_id,
            "service": self.service,
            "namespace": self.namespace,
            "role": self.role,
            "allowed_context": self.allowed_context,
            "require_auth_confirmed": self.require_auth_confirmed,
            "enabled": self.enabled,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any], *, idx: int = 0) -> IdentityStaffRule | None:
        if not isinstance(data, dict):
            return None
        source_id = str(data.get("source_id") or "").strip()
        service = str(data.get("service") or "").strip()
        namespace = str(data.get("namespace") or "").strip()
        role = str(data.get("role") or "").strip().lower()
        if not (source_id and service and namespace and role):
            return None
        raw_ctx = str(data.get("allowed_context") or "familiar_client").strip().lower()
        allowed_ctx: AllowedStaffContext = (
            raw_ctx
            if raw_ctx in ("office_only", "familiar_client", "any_authenticated")
            else "familiar_client"
        )  # type: ignore[assignment]
        rid = str(data.get("id") or f"staff-rule-{idx + 1}").strip()
        rname = str(data.get("name") or f"{service}/{namespace}:{role}").strip()
        raw_req = data.get("require_auth_confirmed", True)
        req_auth = (
            raw_req
            if isinstance(raw_req, bool)
            else str(raw_req).strip().lower() not in ("false", "0", "no")
        )
        raw_en = data.get("enabled", False)
        enabled = (
            raw_en
            if isinstance(raw_en, bool)
            else str(raw_en).strip().lower() in ("true", "1", "yes")
        )
        return cls(
            id=rid,
            name=rname,
            source_id=source_id,
            service=service,
            namespace=namespace,
            role=role,
            allowed_context=allowed_ctx,
            require_auth_confirmed=req_auth,
            enabled=enabled,
        )


@dataclass(frozen=True)
class CalibrationPolicy:
    """Conformal FPR control & synthetic canary self-calibration settings (v0.6.0)."""

    target_fpr_alpha: float = 0.0005  # <= 5 alerts / 10k clean events
    min_emit_bits: float = 5.8
    max_emit_bits: float = 9.0
    base_emit_bits: float = 6.5
    enable_canary_lock: bool = True
    priors_path: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_fpr_alpha": self.target_fpr_alpha,
            "min_emit_bits": self.min_emit_bits,
            "max_emit_bits": self.max_emit_bits,
            "base_emit_bits": self.base_emit_bits,
            "enable_canary_lock": self.enable_canary_lock,
            "priors_path": self.priors_path,
        }


@dataclass
class OddleafPolicy:
    """Immutable-style static deployment context loaded once at engine startup."""

    trusted_cidrs: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = ()
    known_nat_ips: frozenset[str] = field(default_factory=frozenset)
    # Legacy unscoped staff_roles preserved strictly for backwards-compatible reading & migration
    # diagnostics — NEVER used to silently trust unsigned legacy `jwt_role`!
    staff_roles: frozenset[str] = field(default_factory=frozenset)
    identity_staff_rules: tuple[IdentityStaffRule, ...] = ()
    mode: PolicyMode = "observe"
    sensitive_routes: tuple[str, ...] = ()
    connector_allowed_cidrs: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = ()
    calibration: CalibrationPolicy = field(default_factory=CalibrationPolicy)
    source_path: str | None = None

    def is_trusted_ip(self, client_ip: str) -> bool:
        if not self.trusted_cidrs or not client_ip:
            return False
        try:
            addr = ipaddress.ip_address(client_ip.strip())
        except ValueError:
            return False
        return any(addr in net for net in self.trusted_cidrs)

    def is_known_nat_ip(self, client_ip: str) -> bool:
        return bool(client_ip and client_ip.strip() in self.known_nat_ips)

    def is_staff_role(self, role: str | None) -> bool:
        """Legacy helper for config inspection; NEVER grants staff suppression on unsigned claims."""
        return bool(role and role.strip().lower() in self.staff_roles)

    def match_staff_rule(
        self,
        *,
        source_id: str,
        service: str,
        role_sources: list[dict[str, Any]] | tuple[dict[str, Any], ...],
        authentication_confirmed: bool,
        is_trusted_ip: bool,
        is_familiar_client: bool,
    ) -> IdentityStaffRule | None:
        """Match an explicitly enabled source-, service-, and namespace-bound staff rule.

        Returns the matched `IdentityStaffRule` only when:
        - `self.mode` is NOT `"observe"` (observation-only policy NEVER grants staff exceptions),
        - `rule.enabled` is True,
        - `(source_id, service, namespace, role)` match an exact verified present role source,
        - `authentication_confirmed` satisfies `rule.require_auth_confirmed`,
        - network/client context satisfies `rule.allowed_context`.
        """
        if self.mode == "observe" or not self.identity_staff_rules or not source_id or not service:
            return None
        for rule in self.identity_staff_rules:
            if not rule.enabled:
                continue
            if rule.source_id != source_id or rule.service != service:
                continue
            if rule.require_auth_confirmed and not authentication_confirmed:
                continue
            # Check allowed network/client context
            if rule.allowed_context == "office_only" and not is_trusted_ip:
                continue
            if rule.allowed_context == "familiar_client" and not (
                is_trusted_ip or is_familiar_client
            ):
                continue
            # Require exact namespace + exact role from a verified present source
            for rs in role_sources:
                if rs.get("status") != "present":
                    continue
                if str(rs.get("namespace") or "") != rule.namespace:
                    continue
                rs_roles = {str(r).strip().lower() for r in (rs.get("roles") or []) if str(r).strip()}
                if rule.role in rs_roles:
                    return rule
        return None

    def is_extra_sensitive_route(self, route_template: str) -> bool:
        if not self.sensitive_routes or not route_template:
            return False
        low = route_template.lower()
        return any(low == r or low.startswith(r) for r in self.sensitive_routes)

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_path": self.source_path,
            "mode": self.mode,
            "trusted_cidrs": [str(n) for n in self.trusted_cidrs],
            "known_nat_ips": sorted(self.known_nat_ips),
            "staff_roles": sorted(self.staff_roles),
            "identity_staff_rules": [r.to_dict() for r in self.identity_staff_rules],
            "sensitive_routes": list(self.sensitive_routes),
            "connector_allowed_cidrs": [str(n) for n in self.connector_allowed_cidrs],
            "calibration": self.calibration.to_dict(),
        }


def _parse_simple_yaml(text: str) -> dict[str, Any]:
    """Parse minimal flat YAML (`key: [a, b]` or block lists `- item`) without requiring PyYAML."""
    stripped = text.strip()
    if not stripped:
        return {}
    if stripped.startswith("{"):
        parsed = json.loads(stripped)
        return parsed if isinstance(parsed, dict) else {}

    # Prefer PyYAML if installed in the environment, else use stdlib parser below.
    try:
        import yaml  # type: ignore[import-not-found]

        loaded = yaml.safe_load(text)
        return loaded if isinstance(loaded, dict) else {}
    except ImportError:
        pass

    result: dict[str, Any] = {}
    current_key: str | None = None
    for raw_line in text.splitlines():
        cleaned = _strip_yaml_comment(raw_line)
        line = cleaned.strip()
        if not line:
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        if line.startswith("- "):
            if current_key is not None:
                val = _unquote(line[2:].strip())
                if val:
                    existing = result.get(current_key)
                    if not isinstance(existing, list):
                        result[current_key] = []
                    result[current_key].append(val)
            continue
        if ":" in line:
            key, rest = line.split(":", 1)
            key = key.strip()
            rest = rest.strip()
            if indent > 0 and current_key is not None:
                parent = result.get(current_key)
                if not isinstance(parent, dict):
                    parent = {}
                    result[current_key] = parent
                parent[key] = _parse_scalar(rest)
                continue
            current_key = key
            if not rest:
                result.setdefault(key, {})
            elif rest.startswith("[") and rest.endswith("]"):
                inner = rest[1:-1].strip()
                items = [_unquote(p.strip()) for p in inner.split(",") if p.strip()] if inner else []
                result[key] = [i for i in items if i]
                current_key = None
            else:
                result[key] = _parse_scalar(rest)
                current_key = None
    return result


def _parse_scalar(val: str) -> Any:
    u = _unquote(val)
    low = u.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in ("null", "none", "~"):
        return None
    if not (len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"')):
        try:
            if "." in u or "e" in low:
                return float(u)
            return int(u)
        except ValueError:
            pass
    return u


def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            return line[:idx]
    return line


def _unquote(val: str) -> str:
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
        return val[1:-1].strip()
    return val.strip()


def _as_str_list(val: Any) -> list[str]:
    if val is None:
        return []
    if isinstance(val, str):
        return [val.strip()] if val.strip() else []
    if isinstance(val, (list, tuple, set)):
        return [str(x).strip() for x in val if str(x).strip()]
    return []


def _parse_calibration_policy(raw: Any) -> CalibrationPolicy:
    if not isinstance(raw, dict):
        env_priors = os.environ.get("ODDLEAF_PRIORS_PATH", "").strip() or None
        return CalibrationPolicy(priors_path=env_priors)

    def _f(name: str, default: float, lo: float, hi: float) -> float:
        v = raw.get(name)
        if v is None:
            return default
        try:
            return max(lo, min(hi, float(v)))
        except (TypeError, ValueError):
            return default

    alpha = _f("target_fpr_alpha", 0.0005, 1e-6, 0.05)
    min_b = _f("min_emit_bits", 5.8, 4.5, 8.0)
    max_b = _f("max_emit_bits", 9.0, min_b, 12.0)
    base_b = _f("base_emit_bits", 6.5, min_b, max_b)
    raw_lock = raw.get("enable_canary_lock", True)
    if isinstance(raw_lock, bool):
        canary_lock = raw_lock
    else:
        canary_lock = str(raw_lock).strip().lower() not in ("false", "0", "no")
    raw_priors = raw.get("priors_path")
    priors_path = (
        str(raw_priors).strip()
        if raw_priors is not None and str(raw_priors).strip()
        else (os.environ.get("ODDLEAF_PRIORS_PATH", "").strip() or None)
    )
    return CalibrationPolicy(
        target_fpr_alpha=alpha,
        min_emit_bits=min_b,
        max_emit_bits=max_b,
        base_emit_bits=base_b,
        enable_canary_lock=canary_lock,
        priors_path=priors_path,
    )


def policy_from_dict(data: dict[str, Any], *, source_path: str | None = None) -> OddleafPolicy:
    """Construct a validated OddleafPolicy from a parsed dict."""
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for raw_cidr in _as_str_list(data.get("trusted_cidrs")):
        try:
            nets.append(ipaddress.ip_network(raw_cidr, strict=False))
        except ValueError:
            continue

    conn_nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for raw_cidr in _as_str_list(data.get("connector_allowed_cidrs")):
        try:
            conn_nets.append(ipaddress.ip_network(raw_cidr, strict=False))
        except ValueError:
            continue

    nat_ips = frozenset(_as_str_list(data.get("known_nat_ips")))
    staff_roles = frozenset(r.lower() for r in _as_str_list(data.get("staff_roles")))
    raw_staff_rules = data.get("identity_staff_rules")
    parsed_staff_rules: list[IdentityStaffRule] = []
    if isinstance(raw_staff_rules, list):
        for idx, item in enumerate(raw_staff_rules):
            parsed = IdentityStaffRule.from_dict(item, idx=idx)
            if parsed is not None:
                parsed_staff_rules.append(parsed)
    raw_mode = str(data.get("mode") or "observe").strip().lower()
    mode: PolicyMode = "active" if raw_mode == "active" else "observe"
    if any(r.enabled for r in parsed_staff_rules) and "mode" not in data:
        mode = "active"
    sens_routes = tuple(r.lower() for r in _as_str_list(data.get("sensitive_routes")))
    cal_policy = _parse_calibration_policy(data.get("calibration"))

    return OddleafPolicy(
        trusted_cidrs=tuple(nets),
        known_nat_ips=nat_ips,
        staff_roles=staff_roles,
        identity_staff_rules=tuple(parsed_staff_rules),
        mode=mode,
        sensitive_routes=sens_routes,
        connector_allowed_cidrs=tuple(conn_nets),
        calibration=cal_policy,
        source_path=source_path,
    )


def load_policy(path: str | Path | None = None) -> OddleafPolicy:
    """Load OddleafPolicy from explicit path or `ODDLEAF_POLICY_PATH` env var (returns empty policy if absent)."""
    raw_path = path if path is not None else os.environ.get("ODDLEAF_POLICY_PATH", "").strip()
    if not raw_path:
        return OddleafPolicy(calibration=_parse_calibration_policy(None))
    p = Path(raw_path)
    if not p.is_file():
        return OddleafPolicy(calibration=_parse_calibration_policy(None))
    text = p.read_text(encoding="utf-8")
    data = _parse_simple_yaml(text)
    return policy_from_dict(data, source_path=str(p))
