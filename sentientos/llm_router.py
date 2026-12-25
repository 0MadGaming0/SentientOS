"""
llm_router.py  -  Optional 3-role LLM router with .env loader & deterministic fallback.

Roles: planner, worker, verifier.
All LLM outputs are strictly non-authoritative; mutations still require
CapabilityTicketStore approval + dry-run diff + rollback snapshot.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, Mapping, Optional

ROLES = ("planner", "worker", "verifier")
DEFAULT_BASE_URL = "https://api.openai.com/v1"
DEFAULT_TIMEOUT_S = 15.0
DEFAULT_ENV_PATH = Path(__file__).resolve().parent.parent / ".env"

TransportFn = Callable[["RoleConfig", str], str]


def load_dotenv(path: Path | str = DEFAULT_ENV_PATH, override: bool = False) -> Dict[str, str]:
    """Minimal stdlib .env parser. Ignores blank lines and '#' comments."""
    p = Path(path)
    loaded: Dict[str, str] = {}
    if not p.is_file():
        return loaded

    for raw in p.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        if not key:
            continue
        loaded[key] = val
        if override or key not in os.environ:
            os.environ[key] = val
    return loaded


@dataclass(frozen=True)
class RoleConfig:
    role: str
    model: str
    api_key: str
    base_url: str = DEFAULT_BASE_URL
    timeout_s: float = DEFAULT_TIMEOUT_S

    @property
    def configured(self) -> bool:
        return bool(self.model.strip() and self.api_key.strip())

    def __repr__(self) -> str:
        key_state = "[REDACTED]" if self.api_key else "<unset>"
        return (
            f"RoleConfig(role={self.role!r}, model={self.model!r}, "
            f"api_key={key_state}, base_url={self.base_url!r}, timeout_s={self.timeout_s})"
        )


def _default_transport(cfg: RoleConfig, prompt: str) -> str:
    url = cfg.base_url.rstrip("/") + "/chat/completions"
    body = json.dumps({
        "model": cfg.model,
        "messages": [{"role": "user", "content": prompt}],
        "temperature": 0,
    }).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {cfg.api_key}",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=cfg.timeout_s) as resp:
        data = json.loads(resp.read().decode("utf-8", errors="replace"))
    return str(data["choices"][0]["message"]["content"])


class LLMRouter:
    def __init__(
        self,
        roles: Dict[str, RoleConfig],
        transport: Optional[TransportFn] = None,
    ) -> None:
        self._roles = dict(roles)
        self._transport = transport or _default_transport

    @classmethod
    def from_env(
        cls,
        env_path: Optional[Path | str] = DEFAULT_ENV_PATH,
        env: Optional[Mapping[str, str]] = None,
        transport: Optional[TransportFn] = None,
    ) -> "LLMRouter":
        if env is None:
            if env_path is not None:
                load_dotenv(env_path)
            src: Mapping[str, str] = os.environ
        else:
            src = env

        raw_timeout = (src.get("SENTIENTOS_LLM_TIMEOUT_S") or "").strip()
        try:
            timeout_s = float(raw_timeout) if raw_timeout else DEFAULT_TIMEOUT_S
        except ValueError:
            timeout_s = DEFAULT_TIMEOUT_S

        roles: Dict[str, RoleConfig] = {}
        for role in ROLES:
            prefix = f"SENTIENTOS_{role.upper()}"
            roles[role] = RoleConfig(
                role=role,
                model=(src.get(f"{prefix}_MODEL") or "").strip(),
                api_key=(src.get(f"{prefix}_KEY") or "").strip(),
                base_url=(src.get(f"{prefix}_BASE_URL") or DEFAULT_BASE_URL).strip() or DEFAULT_BASE_URL,
                timeout_s=timeout_s,
            )
        return cls(roles=roles, transport=transport)

    def get_role(self, role: str) -> RoleConfig:
        if role not in self._roles:
            raise ValueError(f"Unknown LLM role: '{role}'. Expected one of {ROLES}.")
        return self._roles[role]

    def redact_secrets(self, text: str) -> str:
        out = str(text)
        for cfg in self._roles.values():
            if cfg.api_key:
                out = out.replace(cfg.api_key, "[REDACTED]")
        return out

    def role_status(self) -> Dict[str, Dict[str, Any]]:
        return {
            role: {
                "model": cfg.model,
                "base_url": cfg.base_url,
                "configured": cfg.configured,
                "timeout_s": cfg.timeout_s,
            }
            for role, cfg in self._roles.items()
        }

    def complete(
        self,
        role: str,
        prompt: str,
        fallback: Optional[Callable[[], str]] = None,
    ) -> Dict[str, Any]:
        cfg = self.get_role(role)
        if not cfg.configured:
            return {
                "role": role,
                "model": cfg.model or "deterministic-fallback",
                "text": fallback() if fallback else "",
                "used_fallback": True,
                "error": None,
            }
        try:
            text = self._transport(cfg, prompt)
            return {
                "role": role,
                "model": cfg.model,
                "text": self.redact_secrets(text),
                "used_fallback": False,
                "error": None,
            }
        except (OSError, TimeoutError, urllib.error.URLError, KeyError, IndexError, ValueError) as exc:
            return {
                "role": role,
                "model": cfg.model,
                "text": fallback() if fallback else "",
                "used_fallback": True,
                "error": self.redact_secrets(f"{type(exc).__name__}: {exc}"),
            }

    def propose_note(self, role: str, prompt: str) -> Optional[str]:
        """Non-authoritative advisory proposal; returns None on fallback or failure."""
        res = self.complete(role, prompt, fallback=None)
        if res["used_fallback"] or not res["text"].strip():
            return None
        return res["text"]
