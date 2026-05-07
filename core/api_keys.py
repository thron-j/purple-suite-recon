#!/usr/bin/env python3
"""
API key discovery for Purple Suite passive intelligence integrations.

Keys are never hardcoded here. Resolution order:
1. Process environment.
2. PURPLE_SUITE_SECRETS_FILE / API_KEYS_BACKUP_FILE.
3. E:\\api_keys_backup.txt when present on the operator workstation.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, Optional


KEY_ALIASES: Dict[str, tuple[str, ...]] = {
    "SHODAN_API_KEY": ("SHODAN_API_KEY", "SHODAN_KEY", "SHODANKEY", "SHODAN"),
    "ALIENVAULT_OTX_API_KEY": (
        "ALIENVAULT_OTX_API_KEY",
        "OTX_API_KEY",
        "OTX_KEY",
        "ALIEN_OTX_API_KEY",
        "ALIENVAULT_API_KEY",
        "OTX-API KEY",
    ),
    "VIRUSTOTAL_API_KEY": ("VIRUSTOTAL_API_KEY", "VT_API_KEY", "VIRUSTOTAL", "VT"),
    "GITHUB_TOKEN": ("GITHUB_TOKEN", "GITHUB_API_KEY", "GH_TOKEN", "GITHUB"),
    "CENSYS_API_ID": ("CENSYS_API_ID", "CENSYS_ID"),
    "CENSYS_API_SECRET": ("CENSYS_API_SECRET", "CENSYS_SECRET"),
    "SECURITYTRAILS_API_KEY": ("SECURITYTRAILS_API_KEY", "SECURITY_TRAILS_API_KEY"),
    "URLSCAN_API_KEY": ("URLSCAN_API_KEY", "URLSCAN_KEY"),
    "ABUSEIPDB_API_KEY": ("ABUSEIPDB_API_KEY", "ABUSE_IPDB_API_KEY"),
    "GREYNOISE_API_KEY": ("GREYNOISE_API_KEY", "GREY_NOISE_API_KEY"),
    "BINARYEDGE_API_KEY": ("BINARYEDGE_API_KEY", "BINARY_EDGE_API_KEY"),
    "PULSEDIVE_API_KEY": ("PULSEDIVE_API_KEY", "PULSEDIVE_KEY"),
}


DEFAULT_SECRET_PATHS = (
    Path(r"E:\api_keys_backup.txt"),
    Path("api_keys_backup.txt"),
    Path(".env"),
    Path(".env.local"),
)


def _normalize_name(value: str) -> str:
    return re.sub(r"[^A-Z0-9]+", "_", value.upper()).strip("_")


def _candidate_names(canonical: str) -> set[str]:
    names = {canonical, _normalize_name(canonical)}
    for alias in KEY_ALIASES.get(canonical, ()):
        names.add(alias)
        names.add(_normalize_name(alias))
    return names


def _parse_secret_line(line: str) -> Optional[tuple[str, str]]:
    raw = line.strip()
    if not raw or raw.startswith("#"):
        return None

    # Supports "KEY=value", "key: value", and loose backup notes like
    # "virustotal-- abc123 Request rate..." without exposing values.
    match = re.match(r"^([^:=\-\s][^:=]{0,80}?)(?:\s*[:=]\s*|\s*--+\s*|\s+-\s+)(.+)$", raw)
    if not match:
        return None

    name = _normalize_name(match.group(1))
    value = match.group(2).strip().strip('"').strip("'")
    value = re.split(r"\s+(?:Request rate|rate limit|limit)\b", value, maxsplit=1, flags=re.I)[0].strip()
    return (name, value) if name and value else None


@dataclass(frozen=True)
class APIKeyStatus:
    name: str
    configured: bool
    source: str = ""


class APIKeyManager:
    """Resolve supported API keys from env and local operator secret files."""

    def __init__(self, secret_paths: Optional[Iterable[os.PathLike | str]] = None):
        env_paths = [
            os.environ.get("PURPLE_SUITE_SECRETS_FILE"),
            os.environ.get("API_KEYS_BACKUP_FILE"),
        ]
        configured_paths = [Path(p) for p in env_paths if p]
        configured_paths.extend(Path(p) for p in (secret_paths or DEFAULT_SECRET_PATHS))
        self.secret_paths = tuple(dict.fromkeys(configured_paths))
        self._file_values: Optional[Dict[str, tuple[str, str]]] = None

    def _load_file_values(self) -> Dict[str, tuple[str, str]]:
        if self._file_values is not None:
            return self._file_values

        values: Dict[str, tuple[str, str]] = {}
        for path in self.secret_paths:
            try:
                if not path.exists() or not path.is_file():
                    continue
                for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
                    parsed = _parse_secret_line(line)
                    if not parsed:
                        continue
                    name, value = parsed
                    values.setdefault(name, (value, str(path)))
            except OSError:
                continue

        self._file_values = values
        return values

    def get(self, canonical: str) -> str:
        names = _candidate_names(canonical)
        for name in names:
            value = os.environ.get(name)
            if value:
                return value.strip()

        file_values = self._load_file_values()
        for name in names:
            entry = file_values.get(name)
            if entry:
                return entry[0].strip()
        return ""

    def status(self) -> list[APIKeyStatus]:
        file_values = self._load_file_values()
        statuses: list[APIKeyStatus] = []
        for canonical in KEY_ALIASES:
            names = _candidate_names(canonical)
            env_hit = next((name for name in names if os.environ.get(name)), "")
            if env_hit:
                statuses.append(APIKeyStatus(canonical, True, f"env:{env_hit}"))
                continue
            file_hit = next((file_values[name][1] for name in names if name in file_values), "")
            statuses.append(APIKeyStatus(canonical, bool(file_hit), file_hit))
        return statuses

    def redacted_status(self) -> Dict[str, Dict[str, object]]:
        return {
            status.name: {
                "configured": status.configured,
                "source": status.source,
            }
            for status in self.status()
        }
