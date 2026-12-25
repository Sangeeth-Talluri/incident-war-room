"""Configuration: JSON or YAML file + environment overrides.

No credentials in config files: reference env var NAMES (auth_env), values
stay in your secret manager / environment.

YAML support is a deliberate small subset (nested maps, lists of scalars,
scalars) so the platform stays stdlib-only; JSON is fully supported.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

DEFAULTS: dict[str, Any] = {
    "server": {"host": "0.0.0.0", "port": 8080, "rate_limit_per_minute": 60,
               "max_body_bytes": 1048576},
    "audit": {"path": "audit.jsonl"},
    "graph": {"path": "examples/graph.json"},
    "agents": {"timeout_s": 30, "retries": 1},
    "llm": {"enabled": False, "base_url": "", "model": "", "api_key_env": ""},
    "rbac": {"roles": {"viewer": ["read"], "operator": ["read", "trigger"],
                       "approver": ["read", "trigger", "approve"],
                       "admin": ["read", "trigger", "approve", "admin"]},
             "tokens": {}},  # token -> role, prefer env WAR_ROOM_TOKENS_JSON
    "adapters": {},  # legacy alias, merged into integrators
    "integrators": {},  # {preset, enable, disable, items:{name: spec}}
}


def _scalar(text: str) -> Any:
    text = text.strip()
    if text in ("true", "True"):
        return True
    if text in ("false", "False"):
        return False
    if text in ("null", "~", ""):
        return None
    if (text.startswith('"') and text.endswith('"')) or (text.startswith("'") and text.endswith("'")):
        return text[1:-1]
    try:
        return int(text)
    except ValueError:
        pass
    try:
        return float(text)
    except ValueError:
        return text


def parse_yaml_subset(text: str) -> dict[str, Any]:
    """Nested maps by indentation + scalar lists. Enough for war-room config."""
    root: dict[str, Any] = {}
    stack: list[tuple[int, Any]] = [(-1, root)]
    for raw in text.splitlines():
        line = raw.split(" #", 1)[0].rstrip()
        if not line.strip() or line.strip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        stripped = line.strip()
        while stack and indent <= stack[-1][0]:
            stack.pop()
        parent = stack[-1][1]
        if stripped.startswith("- "):
            if isinstance(parent, list):
                parent.append(_scalar(stripped[2:]))
            continue
        key, _, value = stripped.partition(":")
        key, value = key.strip(), value.strip()
        if not isinstance(parent, dict):
            continue
        if value == "":
            # peek: list or map decided by next line; default map, converted on '- '
            child: dict[str, Any] = {}
            parent[key] = child
            stack.append((indent, child))
        elif value == "[]":
            parent[key] = []
        elif value.startswith("[") and value.endswith("]"):
            parent[key] = [_scalar(v) for v in value[1:-1].split(",") if v.strip()]
        else:
            parent[key] = _scalar(value)
    return root


def _deep_merge(base: dict, override: dict) -> dict:
    out = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _deep_merge(out[key], value)
        else:
            out[key] = value
    return out


def load_config(path: str | Path | None = None) -> dict[str, Any]:
    config = json.loads(json.dumps(DEFAULTS))  # deep copy
    cfg_path = path or os.environ.get("WAR_ROOM_CONFIG")
    if cfg_path and Path(cfg_path).exists():
        text = Path(cfg_path).read_text()
        loaded = json.loads(text) if str(cfg_path).endswith(".json") else parse_yaml_subset(text)
        config = _deep_merge(config, loaded or {})
    # environment overrides (deployment-friendly, 12-factor)
    if os.environ.get("WAR_ROOM_PORT"):
        config["server"]["port"] = int(os.environ["WAR_ROOM_PORT"])
    if os.environ.get("WAR_ROOM_AUDIT_PATH"):
        config["audit"]["path"] = os.environ["WAR_ROOM_AUDIT_PATH"]
    if os.environ.get("WAR_ROOM_GRAPH_PATH"):
        config["graph"]["path"] = os.environ["WAR_ROOM_GRAPH_PATH"]
    if os.environ.get("WAR_ROOM_TOKENS_JSON"):
        config["rbac"]["tokens"] = json.loads(os.environ["WAR_ROOM_TOKENS_JSON"])
    if os.environ.get("WAR_ROOM_LLM_BASE_URL"):
        config["llm"].update(enabled=True, base_url=os.environ["WAR_ROOM_LLM_BASE_URL"],
                             model=os.environ.get("WAR_ROOM_LLM_MODEL", ""),
                             api_key_env="WAR_ROOM_LLM_API_KEY")
    return config


def role_for_token(config: dict[str, Any], token: str) -> str | None:
    if not token:
        return None
    return (config.get("rbac", {}).get("tokens", {}) or {}).get(token)


def can(config: dict[str, Any], role: str | None, permission: str) -> bool:
    if role is None:
        # No tokens configured at all = local/dev mode, everything allowed.
        return not (config.get("rbac", {}).get("tokens") or {})
    return permission in (config.get("rbac", {}).get("roles", {}) or {}).get(role, [])
