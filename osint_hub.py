#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
OSINT Hub — единый запуск Sherlock + Maigret + SpiderFoot.

Запускает выбранные инструменты по одной цели, объединяет находки,
сохраняет сырые данные и генерирует заметки в Obsidian vault.

Пример:
    py E:\\osint\\osint_hub.py torvalds --quick
    py E:\\osint\\osint_hub.py torvalds --deep
    py E:\\osint\\osint_hub.py user@example.com
    py E:\\osint\\osint_hub.py example.com --type domain
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from urllib.parse import quote, urlparse, urlencode

try:
    import phonenumbers
    from phonenumbers import carrier as phone_carrier
    from phonenumbers import geocoder as phone_geocoder
    from phonenumbers import timezone as phone_timezone
except ImportError:  # pragma: no cover - подсказка в UI вместо падения
    phonenumbers = None

BASE = Path(__file__).resolve().parent
SHERLOCK_DIR = BASE / "sherlock"
MAIGRET_DIR = BASE / "maigret"
SPIDERFOOT_DIR = BASE / "spiderfoot"
BLACKBIRD_DIR = BASE / "blackbird"

SHERLOCK_EXE = SHERLOCK_DIR / ".venv" / "Scripts" / "sherlock.exe"
MAIGRET_EXE = MAIGRET_DIR / ".venv" / "Scripts" / "maigret.exe"
SPIDERFOOT_PY = SPIDERFOOT_DIR / ".venv" / "Scripts" / "python.exe"
BLACKBIRD_PY = BLACKBIRD_DIR / ".venv" / "Scripts" / "python.exe"
BLACKBIRD_SCRIPT = BLACKBIRD_DIR / "blackbird.py"

DEFAULT_CONFIG = {
    "vault": str(BASE / "vault"),
    "results": str(BASE / "results"),
    "timeout": 900,
    "maigret_top_sites": 500,
    "parallel": True,
    "account_notes": True,
    "max_account_notes": 500,
    "exclude_nsfw": False,
    "sherlock_local": True,
    "phone_region": "RU",
    "hibp_api_key": "",
    "leaks": True,
}

ANSI_RE = re.compile(r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\)?)")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$")
COMMON_TLDS = {
    "com", "net", "org", "io", "ru", "su", "dev", "ai", "co", "me", "app",
    "info", "biz", "site", "online", "tech", "store", "blog", "cloud", "tv",
    "xyz", "pro", "top", "live", "space", "website", "uk", "de", "fr", "it",
    "es", "nl", "pl", "cz", "se", "no", "fi", "dk", "ch", "at", "be", "ca",
    "us", "au", "nz", "jp", "kr", "cn", "in", "br", "mx", "ar", "tr", "ua",
    "by", "kz", "ge", "am", "az", "il", "ir", "ae", "sa", "za", "eu",
}
NSFW_RE = re.compile(r"(nsfw|porn|\bxxx?\b|adult|18\+|sex)", re.IGNORECASE)
ACCOUNT_RE = re.compile(
    r"^(?P<name>.*?)\s*\(Category:\s*(?P<category>[^)]*)\)\s*<SFURL>(?P<url>.*?)</SFURL>",
    re.DOTALL,
)


# ---------------------------------------------------------------------------
# Модели данных
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    source: str
    site: str
    url: str
    category: str = ""
    tags: list[str] = field(default_factory=list)
    confidence: str = ""
    http_status: int | None = None
    ids: dict[str, str] = field(default_factory=dict)
    nsfw: bool = False
    url_main: str = ""
    response_time: float | None = None
    exists: str = ""


@dataclass
class MergedFinding:
    key: str
    url: str
    domain: str
    names: dict[str, str] = field(default_factory=dict)
    urls: dict[str, str] = field(default_factory=dict)
    url_mains: dict[str, str] = field(default_factory=dict)
    sources: set[str] = field(default_factory=set)
    categories: set[str] = field(default_factory=set)
    tags: set[str] = field(default_factory=set)
    confidences: dict[str, str] = field(default_factory=dict)
    statuses: dict[str, int | None] = field(default_factory=dict)
    response_times: dict[str, float] = field(default_factory=dict)
    exists: dict[str, str] = field(default_factory=dict)
    ids: dict[str, dict[str, str]] = field(default_factory=dict)
    nsfw: bool = False

    @property
    def site(self) -> str:
        for source in ("Maigret", "Blackbird", "Sherlock", "SpiderFoot"):
            if self.names.get(source):
                return self.names[source]
        return self.domain or "unknown"

    @property
    def confidence(self) -> str:
        maigret_conf = (self.confidences.get("Maigret") or "").lower()
        if maigret_conf in {"high", "medium", "low"}:
            return maigret_conf
        if len(self.sources) >= 2:
            return "high"
        if "Sherlock" in self.sources:
            return "medium"
        if "Blackbird" in self.sources:
            return "low"
        return "unverified"

    @property
    def verified(self) -> bool:
        return len(self.sources) >= 2 or self.confidence == "high"


@dataclass
class ToolRun:
    name: str
    command: list[str]
    ok: bool
    timed_out: bool
    exit_code: int | None
    duration: float
    stdout: str
    stderr: str
    outdir: Path
    findings: int = 0
    error: str = ""
    checked: int = 0
    status_counts: dict[str, int] = field(default_factory=dict)
    rows: list[dict] = field(default_factory=list)

    @property
    def status(self) -> str:
        if self.timed_out:
            return "timeout"
        if self.ok:
            return "ok"
        return "error"


# ---------------------------------------------------------------------------
# Утилиты
# ---------------------------------------------------------------------------

def slugify(value: str, max_len: int = 80) -> str:
    value = re.sub(r"[^\w.\-]+", "-", value, flags=re.UNICODE).strip("-._")
    return (value[:max_len] or "target").strip("-._")


def safe_filename(value: str, max_len: int = 120) -> str:
    value = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", value).strip(" .")
    return (value[:max_len] or "target").strip(" .")


def domain_of(url: str) -> str:
    if not url:
        return ""
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "https://" + url
    try:
        host = urlparse(url).netloc.lower().split("@")[-1].split(":")[0]
    except Exception:
        return ""
    if host.startswith("www."):
        host = host[4:]
    return host


def finding_key(url: str, site: str) -> str:
    if not url:
        return "site:" + slugify(site).lower()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "https://" + url
    try:
        parsed = urlparse(url)
    except Exception:
        return "site:" + slugify(site).lower()
    host = parsed.netloc.lower().split("@")[-1].split(":")[0]
    if host.startswith("www."):
        host = host[4:]
    path = re.sub(r"/{2,}", "/", parsed.path or "/").rstrip("/").lower()
    if not host:
        return "site:" + slugify(site).lower()
    return f"{host}{path}"


def md_cell(value: str, limit: int = 300) -> str:
    value = re.sub(r"\s+", " ", str(value)).strip()
    if len(value) > limit:
        value = value[: limit - 1] + "…"
    return value.replace("|", "\\|")


def wl(path: str, alias: str | None = None, table: bool = False) -> str:
    """Wikilink Obsidian. В таблицах alias отделяется экранированной чертой."""
    link = path
    if alias:
        sep = "\\|" if table else "|"
        link = f"{path}{sep}{alias}"
    return f"[[{link}]]"


def md_link(url: str, label: str | None = None) -> str:
    url = url.strip()
    if not url:
        return ""
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "https://" + url
    label = label or url.replace("https://", "").replace("http://", "")
    if len(label) > 72:
        label = label[:69] + "…"
    return f"[{md_cell(label)}](<{url}>)".replace("|", "\\|")


def is_nsfw_text(text: str) -> bool:
    return bool(NSFW_RE.search(text or ""))


def yaml_value(value) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, list):
        return "[" + ", ".join(json.dumps(str(v), ensure_ascii=False) for v in value) + "]"
    return json.dumps(str(value), ensure_ascii=False)


def frontmatter(data: dict) -> str:
    lines = ["---"]
    for key, value in data.items():
        lines.append(f"{key}: {yaml_value(value)}")
    lines.append("---")
    return "\n".join(lines) + "\n"


def read_frontmatter(path: Path) -> tuple[dict, str]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {}, ""
    if not text.startswith("---"):
        return {}, text
    end = text.find("\n---", 3)
    if end < 0:
        return {}, text
    raw = text[3:end]
    data: dict = {}
    for line in raw.splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key, value = key.strip(), value.strip()
        if value.startswith("[") and value.endswith("]"):
            try:
                data[key] = json.loads(value)
            except Exception:
                data[key] = value
        elif value.startswith('"') and value.endswith('"'):
            try:
                data[key] = json.loads(value)
            except Exception:
                data[key] = value.strip('"')
        elif value in {"true", "false"}:
            data[key] = value == "true"
        else:
            try:
                data[key] = int(value)
            except ValueError:
                data[key] = value
    return data, text[end + 4:]


def human_duration(seconds: float) -> str:
    seconds = int(round(seconds))
    if seconds < 60:
        return f"{seconds} с"
    minutes, seconds = divmod(seconds, 60)
    return f"{minutes} мин {seconds} с"


def format_dt(value: str) -> str:
    try:
        return datetime.fromisoformat(value).strftime("%Y-%m-%d %H:%M")
    except Exception:
        return value or "—"


PHONE_RE = re.compile(r"^[+\d][\d\s().-]{6,24}$")


def looks_like_phone(target: str, region: str = "RU") -> bool:
    compact = re.sub(r"[\s().-]+", "", target.strip())
    if not re.fullmatch(r"\+?\d{7,15}", compact):
        return False
    if phonenumbers is None:
        return compact.startswith("+") and 8 <= len(compact) <= 16
    try:
        number = phonenumbers.parse(target.strip(), None if compact.startswith("+") else region)
    except phonenumbers.NumberParseException:
        return False
    return phonenumbers.is_valid_number(number)


def detect_target_type(target: str, phone_region: str = "RU") -> str:
    target = target.strip()
    if EMAIL_RE.match(target):
        return "email"
    if DOMAIN_RE.match(target):
        tld = target.rsplit(".", 1)[-1].lower()
        if tld in COMMON_TLDS or target.lower().startswith("www."):
            return "domain"
    if PHONE_RE.match(target) and looks_like_phone(target, phone_region):
        return "phone"
    return "username"


def target_label(target_type: str) -> str:
    return {
        "username": "никнейм",
        "email": "email",
        "domain": "домен",
        "phone": "телефон",
    }.get(target_type, target_type)


PHONE_TYPE_RU = {
    "mobile": "мобильный",
    "fixed_line": "городской",
    "fixed_line_or_mobile": "городской или мобильный",
    "toll_free": "бесплатный",
    "premium_rate": "платный",
    "shared_cost": "shared cost",
    "voip": "VoIP",
    "personal_number": "личный номер",
    "pager": "пейджер",
    "uan": "UAN",
    "voicemail": "голосовая почта",
    "unknown": "неизвестно",
}


def phone_profile(target: str, region: str = "RU") -> dict:
    """Локальный разбор номера: без обращения к внешним сервисам."""
    raw = target.strip()
    report: dict = {
        "input": raw,
        "available": phonenumbers is not None,
        "valid": False,
        "possible": False,
        "e164": "",
        "international": "",
        "national": "",
        "country_code": None,
        "region": "",
        "location": "",
        "country": "",
        "carrier": "",
        "line_type": "",
        "timezones": [],
        "error": "",
    }
    if phonenumbers is None:
        report["error"] = "Модуль phonenumbers не установлен"
        return report
    try:
        number = phonenumbers.parse(raw, None if raw.startswith("+") else region)
    except phonenumbers.NumberParseException as exc:
        report["error"] = str(exc)
        return report

    report["valid"] = phonenumbers.is_valid_number(number)
    report["possible"] = phonenumbers.is_possible_number(number)
    if not report["valid"] and not report["possible"]:
        report["error"] = "Номер не соответствует формату"
        return report

    try:
        report["e164"] = phonenumbers.format_number(number, phonenumbers.PhoneNumberFormat.E164)
        report["international"] = phonenumbers.format_number(
            number, phonenumbers.PhoneNumberFormat.INTERNATIONAL
        )
        report["national"] = phonenumbers.format_number(
            number, phonenumbers.PhoneNumberFormat.NATIONAL
        )
    except Exception:  # noqa: BLE001 - форматирование не критично
        pass
    report["country_code"] = number.country_code
    report["region"] = phonenumbers.region_code_for_number(number) or ""
    try:
        report["country"] = phone_geocoder.country_name_for_number(number, "ru") or ""
        report["location"] = phone_geocoder.description_for_number(number, "ru") or ""
        if report["location"] == report["country"]:
            report["location"] = ""
    except Exception:  # noqa: BLE001
        report["country"] = ""
        report["location"] = ""
    try:
        report["carrier"] = phone_carrier.name_for_number(number, "ru") or ""
    except Exception:  # noqa: BLE001
        report["carrier"] = ""
    try:
        report["timezones"] = list(phone_timezone.time_zones_for_number(number))
    except Exception:  # noqa: BLE001
        report["timezones"] = []
    type_name = phonenumbers.number_type(number)
    type_map = {
        phonenumbers.PhoneNumberType.MOBILE: "mobile",
        phonenumbers.PhoneNumberType.FIXED_LINE: "fixed_line",
        phonenumbers.PhoneNumberType.FIXED_LINE_OR_MOBILE: "fixed_line_or_mobile",
        phonenumbers.PhoneNumberType.TOLL_FREE: "toll_free",
        phonenumbers.PhoneNumberType.PREMIUM_RATE: "premium_rate",
        phonenumbers.PhoneNumberType.SHARED_COST: "shared_cost",
        phonenumbers.PhoneNumberType.VOIP: "voip",
        phonenumbers.PhoneNumberType.PERSONAL_NUMBER: "personal_number",
        phonenumbers.PhoneNumberType.PAGER: "pager",
        phonenumbers.PhoneNumberType.UAN: "uan",
        phonenumbers.PhoneNumberType.VOICEMAIL: "voicemail",
    }
    key = type_map.get(type_name, "unknown")
    report["line_type"] = PHONE_TYPE_RU.get(key, key)
    return report


LEAK_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
)


def _fetch_json(url: str, headers: dict | None = None, timeout: int = 25) -> tuple[int, dict | list | None, str]:
    request_headers = {"User-Agent": LEAK_UA, "Accept": "application/json"}
    request_headers.update(headers or {})
    last_error = ""
    for attempt in range(2):
        request = urllib.request.Request(url, headers=request_headers)
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                raw = response.read().decode("utf-8", "replace")
                try:
                    return response.status, json.loads(raw), ""
                except json.JSONDecodeError:
                    return response.status, None, raw[:300]
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", "replace")
            try:
                payload = json.loads(raw)
            except json.JSONDecodeError:
                payload = None
            return exc.code, payload, raw[:300]
        except Exception as exc:  # noqa: BLE001 - сеть бывает нестабильной
            last_error = str(exc)
            if attempt == 0:
                time.sleep(0.6)
    return 0, None, last_error


def _hudson_rock(target: str, target_type: str) -> dict:
    report = {
        "source": "Hudson Rock",
        "status": "skipped",
        "found": 0,
        "services": 0,
        "corporate_services": 0,
        "items": [],
        "message": "",
    }
    if target_type not in {"username", "email"}:
        report["message"] = "Hudson Rock проверяет ники и email"
        return report
    param = "username" if target_type == "username" else "email"
    url = (
        "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/"
        f"search-by-{param}?{param}={quote(target, safe='')}"
    )
    status, data, error = _fetch_json(url)
    if not isinstance(data, dict):
        report["status"] = "error"
        report["message"] = error or f"HTTP {status}"
        return report
    message = str(data.get("message") or "")
    report["message"] = message
    stealers = data.get("stealers") or []
    if status >= 400:
        report["status"] = "error"
        return report
    report["status"] = "ok"
    report["found"] = len(stealers)

    def clean(value) -> str:
        text = str(value or "").strip()
        return "" if text.lower() in {"not found", "none", "null", "n/a"} else text

    for item in stealers[:12]:
        antiviruses = [
            clean(name) for name in (item.get("antiviruses") or []) if clean(name)
        ]
        report["items"].append({
            "date": str(item.get("date_compromised") or "")[:10],
            "computer": clean(item.get("computer_name")),
            "os": clean(item.get("operating_system")),
            "family": clean(item.get("stealer_family")),
            "ip": clean(item.get("ip")),
            "malware": clean(item.get("malware_path")),
            "antiviruses": ", ".join(antiviruses) or "—",
            "services": int(item.get("total_user_services") or 0),
            "corporate_services": int(item.get("total_corporate_services") or 0),
        })
    report["services"] = int(data.get("total_user_services") or 0)
    report["corporate_services"] = int(data.get("total_corporate_services") or 0)
    return report


def _leakcheck(target: str, target_type: str) -> dict:
    report = {
        "source": "LeakCheck",
        "status": "skipped",
        "found": 0,
        "sources": [],
        "message": "",
    }
    if target_type != "username":
        report["message"] = "LeakCheck ищет по нику; для email нужен ключ HIBP"
        return report
    url = "https://leakcheck.io/api/public?" + urlencode({"check": target})
    status, data, error = _fetch_json(url)
    if not isinstance(data, dict):
        report["status"] = "error"
        report["message"] = error or f"HTTP {status}"
        return report
    if status >= 400 or not data.get("success"):
        report["status"] = "error"
        report["message"] = str(data.get("error") or data.get("message") or f"HTTP {status}")
        return report
    report["status"] = "ok"
    report["found"] = int(data.get("found") or 0)
    sources = data.get("sources") or []
    if isinstance(sources, list):
        cleaned = []
        for source in sources:
            if not isinstance(source, dict):
                continue
            cleaned.append({
                "name": str(source.get("name") or ""),
                "date": str(source.get("date") or ""),
            })
        cleaned.sort(key=lambda item: item.get("date", ""), reverse=True)
        report["sources"] = cleaned[:15]
    return report


def _hibp(target: str, target_type: str, api_key: str) -> dict:
    report = {
        "source": "Have I Been Pwned",
        "status": "skipped",
        "found": 0,
        "breaches": [],
        "message": "",
    }
    if target_type != "email":
        report["message"] = "HIBP проверяет только email"
        return report
    if not api_key:
        report["status"] = "no_key"
        report["message"] = "Добавь hibp_api_key в config.json"
        return report
    url = (
        "https://haveibeenpwned.com/api/v3/breachedaccount/"
        f"{quote(target, safe='')}?truncateResponse=false"
    )
    status, data, error = _fetch_json(url, headers={"hibp-api-key": api_key})
    if status == 404:
        report["status"] = "ok"
        return report
    if status == 401:
        report["status"] = "error"
        report["message"] = "HIBP отклонил ключ"
        return report
    if status == 429:
        report["status"] = "error"
        report["message"] = "HIBP: превышен лимит запросов"
        return report
    if not isinstance(data, list):
        report["status"] = "error"
        report["message"] = error or f"HTTP {status}"
        return report
    report["status"] = "ok"
    report["found"] = len(data)
    for breach in data[:30]:
        report["breaches"].append({
            "name": str(breach.get("Name") or ""),
            "title": str(breach.get("Title") or ""),
            "date": str(breach.get("BreachDate") or ""),
            "accounts": int(breach.get("PwnCount") or 0),
            "classes": list(breach.get("DataClasses") or []),
        })
    return report


def check_leaks(target: str, target_type: str, config: dict) -> dict:
    """Проверка утечек: Hudson Rock, LeakCheck и HIBP (если есть ключ)."""
    report = {
        "target": target,
        "target_type": target_type,
        "stealer": _hudson_rock(target, target_type),
        "breaches": _leakcheck(target, target_type),
        "hibp": _hibp(target, target_type, str(config.get("hibp_api_key") or "").strip()),
        "total": 0,
        "errors": [],
    }
    total = report["stealer"]["found"] + report["breaches"]["found"] + report["hibp"]["found"]
    report["total"] = total
    for key in ("stealer", "breaches", "hibp"):
        item = report[key]
        if item["status"] == "error":
            report["errors"].append(f"{item['source']}: {item['message']}")
    return report


def confidence_ru(value: str) -> str:
    return {
        "high": "высокая",
        "medium": "средняя",
        "low": "низкая",
        "unverified": "не проверено",
    }.get(value, value or "—")


# ---------------------------------------------------------------------------
# Машиночитаемый прогресс для веб-панели
# ---------------------------------------------------------------------------

_PROGRESS_ENABLED = False
_PROGRESS_LOCK = threading.Lock()


def set_progress(enabled: bool) -> None:
    global _PROGRESS_ENABLED
    _PROGRESS_ENABLED = bool(enabled)


def emit(event: str, **data) -> None:
    """Печатает одну JSON-строку события, если включён режим прогресса."""
    if not _PROGRESS_ENABLED:
        return
    payload = {"event": event}
    payload.update(data)
    line = json.dumps(payload, ensure_ascii=False, default=str)
    with _PROGRESS_LOCK:
        print(line, flush=True)


# ---------------------------------------------------------------------------
# Конфигурация и запуск процессов
# ---------------------------------------------------------------------------

def obsidian_vaults() -> list[dict]:
    """Зарегистрированные в Obsidian vault'ы (id, путь, открыт ли)."""
    candidates: list[Path] = []
    appdata = os.environ.get("APPDATA")
    if appdata:
        candidates.append(Path(appdata) / "Obsidian" / "obsidian.json")
        candidates.append(Path(appdata) / "obsidian" / "obsidian.json")
    candidates.append(Path.home() / ".config" / "obsidian" / "obsidian.json")

    seen: set[Path] = set()
    for config_path in candidates:
        if config_path in seen:
            continue
        seen.add(config_path)
        if not config_path.is_file():
            continue
        try:
            data = json.loads(config_path.read_text(encoding="utf-8-sig"))
        except Exception:
            continue
        raw_vaults = data.get("vaults")
        if not isinstance(raw_vaults, dict):
            continue
        vaults: list[dict] = []
        for vault_id, info in raw_vaults.items():
            raw_path = info.get("path") if isinstance(info, dict) else None
            if not raw_path:
                continue
            try:
                root = Path(raw_path).resolve()
            except OSError:
                continue
            if not root.is_dir():
                continue
            vaults.append({
                "id": str(vault_id),
                "path": root,
                "open": bool(info.get("open")),
                "ts": int(info.get("ts") or 0),
            })
        if vaults:
            return vaults
    return []


def detect_obsidian_vault() -> Path | None:
    """Открытый (или последний) vault Obsidian, если он есть."""
    vaults = obsidian_vaults()
    if not vaults:
        return None
    vaults.sort(key=lambda item: (item["open"], item["ts"]), reverse=True)
    return vaults[0]["path"]


def obsidian_uri(path: Path) -> str | None:
    """obsidian://open для зарегистрированного vault или None."""
    try:
        resolved = path.resolve()
    except OSError:
        resolved = path
    for vault in obsidian_vaults():
        root = vault["path"]
        try:
            relative = resolved.relative_to(root)
        except ValueError:
            continue
        return (
            "obsidian://open"
            f"?vault={quote(vault['id'], safe='')}"
            f"&file={quote(relative.as_posix(), safe='')}"
        )
    return None


def load_config() -> dict:
    config = dict(DEFAULT_CONFIG)
    path = BASE / "config.json"
    explicit_vault = False
    if path.exists():
        try:
            user_config = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(user_config, dict):
                config.update(user_config)
                explicit_vault = bool(user_config.get("vault"))
        except Exception as exc:
            print(f"[!] Не удалось прочитать config.json: {exc}", file=sys.stderr)
    if not explicit_vault:
        detected = detect_obsidian_vault()
        if detected:
            config["vault"] = str(detected)
    return config


def run_tool(name: str, command: list[str], cwd: Path, timeout: int, logdir: Path) -> ToolRun:
    logdir.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.update({
        "PYTHONIOENCODING": "utf-8",
        "PYTHONUTF8": "1",
        "NO_COLOR": "1",
        "TERM": "dumb",
    })
    creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) if os.name == "nt" else 0

    started = time.monotonic()
    timed_out = False
    exit_code: int | None = None
    stdout = ""
    stderr = ""
    error = ""
    try:
        proc = subprocess.Popen(
            command,
            cwd=str(cwd),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            creationflags=creationflags,
        )
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            if os.name == "nt":
                subprocess.run(
                    ["taskkill", "/T", "/F", "/PID", str(proc.pid)],
                    capture_output=True,
                    text=True,
                )
            else:
                proc.kill()
            try:
                stdout, stderr = proc.communicate(timeout=15)
            except subprocess.TimeoutExpired:
                stdout, stderr = "", ""
        exit_code = proc.returncode
    except FileNotFoundError as exc:
        error = f"не найден исполняемый файл: {exc}"
    except Exception as exc:  # noqa: BLE001 - нужен любой сбой инструмента
        error = str(exc)

    duration = time.monotonic() - started
    stdout = ANSI_RE.sub("", stdout or "")
    stderr = ANSI_RE.sub("", stderr or "")
    log_text = (
        f"$ {subprocess.list2cmdline(command)}\n\n"
        f"--- stdout ---\n{stdout}\n\n--- stderr ---\n{stderr}\n"
    )
    (logdir / "run.log").write_text(log_text, encoding="utf-8")

    ok = exit_code == 0 and not timed_out and not error
    return ToolRun(
        name=name,
        command=command,
        ok=ok,
        timed_out=timed_out,
        exit_code=exit_code,
        duration=duration,
        stdout=stdout,
        stderr=stderr,
        outdir=logdir,
        error=error,
    )


# ---------------------------------------------------------------------------
# Парсеры результатов
# ---------------------------------------------------------------------------

def parse_sherlock(run: ToolRun, target: str) -> list[Finding]:
    findings: list[Finding] = []
    run.rows = []
    counts: Counter = Counter()
    csv_path = run.outdir / f"{target}.csv"
    if not csv_path.exists():
        candidates = list(run.outdir.glob("*.csv"))
        if not candidates:
            return findings
        csv_path = candidates[0]
    try:
        with csv_path.open("r", encoding="utf-8-sig", newline="") as handle:
            for row in csv.DictReader(handle):
                exists = (row.get("exists") or "").strip()
                if not exists:
                    continue
                site = (row.get("name") or "").strip()
                url = (row.get("url_user") or "").strip()
                url_main = (row.get("url_main") or "").strip()
                if not site:
                    continue
                try:
                    http_status = int(row.get("http_status") or 0) or None
                except (TypeError, ValueError):
                    http_status = None
                raw_time = str(row.get("response_time_s") or "").strip()
                try:
                    response_time = float(raw_time) if raw_time else None
                except ValueError:
                    response_time = None
                counts[exists] += 1
                run.rows.append({
                    "site": site,
                    "url": url,
                    "url_main": url_main,
                    "exists": exists,
                    "http_status": http_status,
                    "response_time_s": round(response_time, 3) if response_time is not None else None,
                })
                if exists != "Claimed" or not url:
                    continue
                findings.append(Finding(
                    source="Sherlock",
                    site=site,
                    url=url,
                    http_status=http_status,
                    nsfw=is_nsfw_text(site),
                    url_main=url_main,
                    response_time=response_time,
                    exists=exists,
                ))
    except Exception as exc:  # noqa: BLE001 - битый CSV не должен ронять запуск
        run.error = f"{run.error} парсинг CSV: {exc}".strip()
    run.checked = sum(counts.values())
    run.status_counts = dict(counts)
    return findings


def blackbird_ready() -> bool:
    return BLACKBIRD_PY.is_file() and BLACKBIRD_SCRIPT.is_file()


BLACKBIRD_NOISE_RE = re.compile(
    r"(advancedsearch|/api/|/api\?|[?&](q|query|term)=|/search\b|://(?:[^/]*\.)?api\.)",
    re.IGNORECASE,
)


def blackbird_payload(run: ToolRun) -> Path | None:
    direct = run.outdir / "blackbird.json"
    if direct.is_file():
        return direct
    candidates = sorted(
        run.outdir.glob("*blackbird*.json"),
        key=lambda path: path.stat().st_mtime,
        reverse=True,
    )
    return candidates[0] if candidates else None


def parse_blackbird(run: ToolRun, target: str) -> list[Finding]:
    findings: list[Finding] = []
    payload = blackbird_payload(run)
    if payload is None:
        run.error = f"{run.error} JSON Blackbird не найден".strip()
        return findings
    try:
        data = json.loads(payload.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001 - битый JSON не должен ронять запуск
        run.error = f"{run.error} парсинг Blackbird: {exc}".strip()
        return findings
    if not isinstance(data, list):
        return findings
    for item in data:
        if not isinstance(item, dict) or item.get("status") != "FOUND":
            continue
        url = str(item.get("url") or "").strip()
        site = str(item.get("name") or "").strip()
        if not url or not site or BLACKBIRD_NOISE_RE.search(url):
            continue
        findings.append(Finding(
            source="Blackbird",
            site=site,
            url=url,
            category=str(item.get("category") or ""),
            confidence="low",
            nsfw=is_nsfw_text(site),
        ))
    return findings


def parse_maigret(run: ToolRun, target: str) -> list[Finding]:
    findings: list[Finding] = []
    paths = sorted(run.outdir.glob("report_*_ndjson.json"))
    if not paths:
        paths = sorted(run.outdir.glob("*.ndjson")) + sorted(run.outdir.glob("report_*.json"))
    for path in paths:
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for line in lines:
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            status = obj.get("status") or {}
            if status.get("status") != "Claimed":
                continue
            # Maigret может рекурсивно сохранять отчёты по извлечённым никам;
            # в досье цели берём только её собственные находки.
            record_username = obj.get("username") or status.get("username")
            if record_username and record_username != target:
                continue
            site_obj = obj.get("site") or {}
            url = (status.get("url") or obj.get("url_user") or "").strip()
            site = (status.get("site_name") or obj.get("sitename") or site_obj.get("source") or "").strip()
            # Maigret добавляет к имени источник в скобках: "GitHubGist [GitHub]".
            site = re.sub(r"\s*\[[^\]]*\]\s*$", "", site).strip()
            if not url or not site:
                continue
            tags = status.get("tags") or site_obj.get("tags") or []
            if not isinstance(tags, list):
                tags = [str(tags)]
            ids = status.get("ids") or {}
            if not isinstance(ids, dict):
                ids = {}
            clean_ids = {str(k): str(v) for k, v in ids.items() if v not in (None, "", [], {})}
            try:
                http_status = int(obj.get("http_status") or 0) or None
            except (TypeError, ValueError):
                http_status = None
            findings.append(Finding(
                source="Maigret",
                site=site,
                url=url,
                category=", ".join(str(t) for t in tags),
                tags=[str(t) for t in tags],
                confidence=(status.get("confidence") or "").lower(),
                http_status=http_status,
                ids=clean_ids,
                nsfw=is_nsfw_text(" ".join([site, " ".join(str(t) for t in tags)])),
            ))
    return findings


def parse_json_line(line: str) -> dict | None:
    line = line.strip().rstrip(",")
    if not line:
        return None
    try:
        value = json.loads(line)
        return value if isinstance(value, dict) else None
    except json.JSONDecodeError:
        pass
    try:
        value, _ = json.JSONDecoder().raw_decode(line)
        return value if isinstance(value, dict) else None
    except json.JSONDecodeError:
        return None


def parse_spiderfoot(run: ToolRun) -> tuple[list[Finding], list[dict]]:
    findings: list[Finding] = []
    events: list[dict] = []
    if run.stdout.strip():
        (run.outdir / "spiderfoot.jsonl").write_text(run.stdout, encoding="utf-8")
    for line in run.stdout.splitlines():
        if not line.strip().startswith("{"):
            continue
        obj = parse_json_line(line)
        if not obj:
            continue
        event_type = str(obj.get("type") or "")
        data = str(obj.get("data") or "")
        module = str(obj.get("module") or "")
        if event_type.lower() == "account on external site":
            match = ACCOUNT_RE.match(data)
            if not match:
                continue
            url = match.group("url").strip()
            name = re.sub(r"\s+", " ", match.group("name")).strip()
            category = match.group("category").strip()
            if not url or not name:
                continue
            findings.append(Finding(
                source="SpiderFoot",
                site=name,
                url=url,
                category=category,
                tags=[category] if category else [],
                nsfw=is_nsfw_text(f"{category} {name}"),
            ))
        elif event_type.lower() != "username":
            events.append({"type": event_type, "data": data, "module": module})
    return findings, events


# ---------------------------------------------------------------------------
# Слияние
# ---------------------------------------------------------------------------

def merge_findings(findings: list[Finding]) -> list[MergedFinding]:
    merged: dict[str, MergedFinding] = {}
    for finding in findings:
        key = finding_key(finding.url, finding.site)
        item = merged.get(key)
        if item is None:
            item = MergedFinding(
                key=key,
                url=finding.url,
                domain=domain_of(finding.url),
            )
            merged[key] = item
        item.sources.add(finding.source)
        item.names.setdefault(finding.source, finding.site)
        item.urls.setdefault(finding.source, finding.url)
        if finding.url_main:
            item.url_mains.setdefault(finding.source, finding.url_main)
        if finding.exists:
            item.exists[finding.source] = finding.exists
        if finding.category:
            for part in re.split(r"[,;]+", finding.category):
                part = part.strip()
                if part:
                    item.categories.add(part)
        item.tags.update(tag.strip() for tag in finding.tags if str(tag).strip())
        if finding.confidence:
            item.confidences[finding.source] = finding.confidence
        item.statuses[finding.source] = finding.http_status
        if finding.response_time is not None:
            item.response_times[finding.source] = finding.response_time
        if finding.ids:
            item.ids[finding.source] = finding.ids
        item.nsfw = item.nsfw or finding.nsfw
        if len(finding.url) > 0 and (not item.url or finding.url.startswith("http")):
            item.url = finding.url

    result = list(merged.values())
    confidence_order = {"high": 0, "medium": 1, "low": 2, "unverified": 3}
    result.sort(key=lambda item: (
        -len(item.sources),
        confidence_order.get(item.confidence, 4),
        item.site.lower(),
        item.domain,
    ))
    return result


# ---------------------------------------------------------------------------
# Obsidian: запись заметок
# ---------------------------------------------------------------------------

def ensure_vault(vault: Path) -> None:
    for sub in ("OSINT Hub/Targets", "OSINT Hub/Accounts", "OSINT Hub/Runs",
                "OSINT Hub/Sources", "OSINT Hub/Attachments"):
        (vault / sub).mkdir(parents=True, exist_ok=True)
    obsidian = vault / ".obsidian"
    obsidian.mkdir(parents=True, exist_ok=True)
    app_json = obsidian / "app.json"
    if not app_json.exists():
        app_json.write_text(json.dumps({
            "alwaysUpdateLinks": True,
            "newFileLocation": "folder",
            "newFileFolderPath": "OSINT Hub",
            "attachmentFolderPath": "OSINT Hub/Attachments",
            "showUnsupportedFiles": True,
        }, ensure_ascii=False, indent=2), encoding="utf-8")


def write_if_missing(path: Path, content: str) -> None:
    if not path.exists():
        path.write_text(content, encoding="utf-8")


SOURCES = {
    "Sherlock": """---
type: osint-source
tool: Sherlock
license: MIT
repo: https://github.com/sherlock-project/sherlock
local_path: E:/osint/sherlock
tags: [osint/source, osint/tool]
---
# Sherlock

Поиск аккаунтов по никнейму на ~400 сайтах.

- Локальная копия: `E:\\osint\\sherlock`
- Venv: `E:\\osint\\sherlock\\.venv`
- Запуск: `sherlock.exe <ник> --local --csv --print-all`
- База сайтов: `sherlock_project\\resources\\data.json`
- Лицензия: MIT

Используется в [[OSINT Hub/00 Index|OSINT Hub]] как быстрый базовый источник.
""",
    "Maigret": """---
type: osint-source
tool: Maigret
license: MIT
repo: https://github.com/soxoj/maigret
local_path: E:/osint/maigret
tags: [osint/source, osint/tool]
---
# Maigret

Поиск аккаунтов по никнейму с базой ~18 000 сайтов, извлечением ID и отчётами.

- Локальная копия: `E:\\osint\\maigret` (shallow clone)
- Venv: `E:\\osint\\maigret\\.venv`
- Запуск: `maigret.exe <ник> --json ndjson --top-sites 500`
- База: `C:\\Users\\<user>\\.maigret\\data.json` (автообновление)
- Лицензия: MIT

Основной источник в [[OSINT Hub/00 Index|OSINT Hub]]: больше покрытие и confidence.
""",
    "SpiderFoot": """---
type: osint-source
tool: SpiderFoot
license: MIT
repo: https://github.com/smicallef/spiderfoot
local_path: E:/osint/spiderfoot
tags: [osint/source, osint/tool]
---
# SpiderFoot

OSINT-фреймворк с 200+ модулями. Для никнейма используется модуль `sfp_accounts`
(база WhatsMyName, 500+ сайтов), для email/домена — другие модули.

- Локальная копия: `E:\\osint\\spiderfoot`
- Venv: `E:\\osint\\spiderfoot\\.venv` (Python 3.11)
- Запуск: `python sf.py -s <цель> -t USERNAME -m sfp_accounts -o json -q`
- Лицензия: MIT

Даёт много «непроверенных» находок, поэтому в отчёте они помечаются отдельно.
""",
    "Blackbird": """---
type: osint-source
tool: Blackbird
license: CC BY-NC-SA 4.0
repo: https://github.com/p1ngul1n0/blackbird
local_path: E:/osint/blackbird
tags: [osint/source, osint/tool]
---
# Blackbird

Поиск аккаунтов по нику и email по базе WhatsMyName (около 690 сайтов).

- Локальная копия: `E:\\osint\\blackbird`
- Venv: `E:\\osint\\blackbird\\.venv` (Python 3.13)
- Запуск: `python blackbird.py -u <ник> --json --no-update`
- Для email: `-e <email>`
- Лицензия: CC BY-NC-SA 4.0 (некоммерческое использование)

Результаты бывают шумными: поисковые и API-URL отфильтровываются,
одиночные находки помечаются низкой уверенностью.
""",
    "Leaks": """---
type: osint-source
tool: Leaks
tags: [osint/source, osint/leaks]
---
# Проверка утечек

- **Hudson Rock** — бесплатный поиск по infostealer-логам (ник, email).
  Пароли и логины не сохраняются, только метаданные заражений.
- **LeakCheck** — публичный поиск по нику: количество записей и имена баз.
- **Have I Been Pwned** — только с личным API-ключом `hibp_api_key`.

Проверка не заменяет ручную верификацию и не гарантирует полноту баз.
""",
}


def write_sources(vault: Path) -> None:
    for name, content in SOURCES.items():
        write_if_missing(vault / "OSINT Hub" / "Sources" / f"{name}.md", content)


def list_runs(vault: Path, target: str, limit: int = 20) -> list[dict]:
    runs = []
    for path in (vault / "OSINT Hub" / "Runs").glob("*.md"):
        meta, _ = read_frontmatter(path)
        if str(meta.get("target")) == target:
            meta["_path"] = path
            runs.append(meta)
    runs.sort(key=lambda item: str(item.get("started", "")), reverse=True)
    return runs[:limit]


def intel_markdown(intel: dict | None, heading: str = "##") -> list[str]:
    """Секции телефона и утечек для заметок."""
    if not intel:
        return []
    lines: list[str] = []
    phone = intel.get("phone")
    if phone:
        lines.append(f"{heading} Телефон\n")
        lines.append("| Поле | Значение |")
        lines.append("|---|---|")
        zones = phone.get("timezones") or []
        zone_text = (
            zones[0] + (f" (+{len(zones) - 1})" if len(zones) > 1 else "")
            if zones else "—"
        )
        rows = [
            ("E.164", phone.get("e164") or phone.get("input") or "—"),
            ("Международный", phone.get("international") or "—"),
            ("Национальный", phone.get("national") or "—"),
            ("Страна", phone.get("country") or "—"),
            ("Регион", phone.get("region") or "—"),
            ("Локация", phone.get("location") or "—"),
            ("Оператор", phone.get("carrier") or "не определён"),
            ("Тип линии", phone.get("line_type") or "—"),
            ("Часовые пояса", zone_text),
            ("Валиден", "да" if phone.get("valid") else "нет"),
        ]
        for key, value in rows:
            lines.append(f"| {key} | {md_cell(str(value), 200)} |")
        if phone.get("error"):
            lines.append(f"\n> [!warning] {md_cell(str(phone['error']), 300)}")
        lines.append("")

    leaks = intel.get("leaks")
    if leaks:
        lines.append(f"{heading} Утечки\n")
        lines.append("> [!warning] Совпадение по нику или email не доказывает, что записи принадлежат цели: проверяй вручную.\n")
        stealer = leaks.get("stealer") or {}
        breaches = leaks.get("breaches") or {}
        hibp = leaks.get("hibp") or {}
        lines.append("### Infostealer-логи (Hudson Rock)\n")
        if stealer.get("status") == "ok" and stealer.get("found"):
            lines.append(
                f"Найдено записей: **{stealer.get('found')}**, "
                f"сервисов в логах: **{stealer.get('services', 0)}**, "
                f"корпоративных: **{stealer.get('corporate_services', 0)}**.\n"
            )
            lines.append("| Дата | Компьютер | ОС | Семейство | IP | Сервисы |")
            lines.append("|---|---|---|---|---|---:|")
            for item in stealer.get("items") or []:
                lines.append(
                    f"| {md_cell(str(item.get('date') or '—'), 30)} "
                    f"| {md_cell(str(item.get('computer') or '—'), 80)} "
                    f"| {md_cell(str(item.get('os') or '—'), 100)} "
                    f"| {md_cell(str(item.get('family') or '—'), 60)} "
                    f"| {md_cell(str(item.get('ip') or '—'), 60)} "
                    f"| {item.get('services', 0)} |"
                )
            lines.append("\n> Пароли и логины из логов не сохраняются.")
        elif stealer.get("status") == "ok":
            lines.append("Записей не найдено.")
        else:
            lines.append(f"Недоступно: {md_cell(str(stealer.get('message') or stealer.get('status')), 300)}")
        lines.append("")

        lines.append("### Базы утечек (LeakCheck)\n")
        if breaches.get("status") == "ok" and breaches.get("found"):
            lines.append(f"Записей: **{breaches.get('found')}**. Свежие источники:\n")
            for source in breaches.get("sources") or []:
                lines.append(f"- {md_cell(str(source.get('name') or '—'), 80)} · {md_cell(str(source.get('date') or '—'), 20)}")
        elif breaches.get("status") == "ok":
            lines.append("Совпадений не найдено.")
        elif breaches.get("status") == "skipped":
            lines.append("Не применимо: LeakCheck ищет по нику.")
        else:
            lines.append(f"Недоступно: {md_cell(str(breaches.get('message') or breaches.get('status')), 300)}")
        lines.append("")

        lines.append("### Have I Been Pwned\n")
        if hibp.get("status") == "ok" and hibp.get("found"):
            lines.append(f"Найдено утечек: **{hibp.get('found')}**.\n")
            for breach in (hibp.get("breaches") or [])[:20]:
                lines.append(
                    f"- {md_cell(str(breach.get('title') or breach.get('name') or '—'), 100)}"
                    f" · {md_cell(str(breach.get('date') or '—'), 20)}"
                    f" · {int(breach.get('accounts') or 0):,}".replace(",", " ")
                )
        elif hibp.get("status") == "no_key":
            lines.append("Ключ HIBP не настроен: добавь `hibp_api_key` в `config.json`.")
        elif hibp.get("status") == "ok":
            lines.append("Совпадений не найдено.")
        elif hibp.get("status") == "skipped":
            lines.append("Не применимо для этого типа цели.")
        else:
            lines.append(f"Недоступно: {md_cell(str(hibp.get('message') or hibp.get('status')), 300)}")
        lines.append("")
    return lines


def write_target_note(
    vault: Path,
    target: str,
    target_type: str,
    run_id: str,
    started: datetime,
    merged: list[MergedFinding],
    tool_runs: list[ToolRun],
    extra_events: list[dict],
    attachments: list[Path],
    account_links: dict[str, str],
    excluded_nsfw: int,
    max_ids: int = 25,
    intel: dict | None = None,
) -> Path:
    target_file = safe_filename(target)
    path = vault / "OSINT Hub" / "Targets" / f"{target_file}.md"
    previous, _ = read_frontmatter(path) if path.exists() else ({}, "")
    created = previous.get("created") or started.isoformat(timespec="seconds")
    updated = started.isoformat(timespec="seconds")

    total = len(merged)
    verified = sum(1 for item in merged if item.verified)
    by_source = Counter()
    for item in merged:
        for source in item.sources:
            by_source[source] += 1
    combos = Counter(tuple(sorted(item.sources)) for item in merged)

    lines: list[str] = []
    lines.append(frontmatter({
        "type": "osint-target",
        "target": target,
        "target_type": target_type,
        "created": created,
        "updated": updated,
        "sources": [run.name for run in tool_runs],
        "found": total,
        "verified": verified,
        "account_notes": len(account_links),
        "tags": ["osint/target", f"osint/{target_type}"],
    }))
    lines.append(f"# {target}\n")
    lines.append("> [!summary] Сводка")
    lines.append(f"> **Тип цели:** {target_label(target_type)}  ")
    lines.append(f"> **Обновлено:** {updated.replace('T', ' ')}  ")
    lines.append(f"> **Найдено аккаунтов:** {total}  ")
    lines.append(f"> **Подтверждено 2+ источниками:** {verified}  ")
    if intel and intel.get("leaks"):
        lines.append(f"> **Совпадений в утечках:** {intel['leaks'].get('total', 0)}  ")
    if intel and intel.get("phone"):
        phone = intel["phone"]
        lines.append(
            f"> **Телефон:** {phone.get('e164') or phone.get('input') or '—'}"
            f" · {phone.get('carrier') or 'оператор не определён'}  "
        )
    source_parts = []
    for name in ("Sherlock", "Maigret", "Blackbird", "SpiderFoot"):
        if not any(run.name == name for run in tool_runs):
            continue
        label = f"{name}: {by_source.get(name, 0)}"
        if name == "Sherlock":
            checked = next((run.checked for run in tool_runs if run.name == "Sherlock"), 0)
            if checked:
                label += f" из {checked}"
        source_parts.append(label)
    if source_parts:
        lines.append("> **По источникам:** " + ", ".join(source_parts) + "  ")
    if excluded_nsfw:
        lines.append(f"> **Исключено NSFW:** {excluded_nsfw}  ")
    lines.append(f"> **Запуск:** [[OSINT Hub/Runs/{run_id} {target_file}|{started.strftime('%Y-%m-%d %H:%M')}]]")
    lines.append("")
    lines.append("> [!tip] Как читать таблицу")
    lines.append("> «Не проверено» — находка только из SpiderFoot, самого шумного источника: проверяй вручную.  ")
    lines.append("> «Высокая» — Maigret high или подтверждение двумя инструментами.  ")
    lines.append("> Пометка NSFW означает взрослый сайт; отключается флагом `--exclude-nsfw`.")
    lines.append("")

    lines.extend(intel_markdown(intel))

    if total == 0:
        lines.append("## Аккаунты\n")
        lines.append("Ничего не найдено. Проверь логи инструментов ниже: возможны блокировки, таймауты или смена разметки сайтов.\n")
    else:
        lines.append("## Аккаунты\n")
        lines.append("| # | Сайт | Ссылка | Источники | Уверенность |")
        lines.append("|---:|---|---|---|---|")
        for index, item in enumerate(merged, 1):
            site_label = item.site + (" (NSFW)" if item.nsfw else "")
            if item.domain and item.key in account_links:
                site_cell = wl(account_links[item.key], site_label, table=True)
            else:
                site_cell = md_cell(site_label)
            sources = ", ".join(sorted(item.sources))
            url_cell = md_link(item.url, item.domain or item.site)
            lines.append(
                f"| {index} | {site_cell} | {url_cell} | {md_cell(sources)} | {confidence_ru(item.confidence)} |"
            )
        lines.append("")

        lines.append("### Совпадения между источниками\n")
        combo_rows = []
        source_order = ["Maigret", "Blackbird", "Sherlock", "SpiderFoot"]
        for combo, count in sorted(combos.items(), key=lambda pair: (-len(pair[0]), pair[0])):
            label = " + ".join(source_order[i] for i, name in enumerate(source_order) if name in combo)
            combo_rows.append(f"- {label}: **{count}**")
        lines.extend(combo_rows)
        lines.append("")

    detailed = [item for item in merged if item.ids][:max_ids]
    if detailed:
        lines.append("## Дополнительные данные профилей\n")
        for item in detailed:
            lines.append(f"### {item.site}\n")
            for source, ids in item.ids.items():
                if not ids:
                    continue
                lines.append(f"**{source}:**")
                for key, value in ids.items():
                    lines.append(f"- {md_cell(key, 80)}: {md_cell(value, 500)}")
                lines.append("")
        lines.append("")

    if extra_events:
        lines.append("## Прочие события SpiderFoot\n")
        lines.append("| Тип | Данные | Модуль |")
        lines.append("|---|---|---|")
        for event in extra_events[:300]:
            lines.append(
                f"| {md_cell(event.get('type', ''), 80)} | {md_cell(event.get('data', ''), 400)} | {md_cell(event.get('module', ''), 80)} |"
            )
        if len(extra_events) > 300:
            lines.append(f"\n> Показаны первые 300 из {len(extra_events)} событий; полный список — в сыром JSON.")
        lines.append("")

    lines.append("## Покрытие и ошибки\n")
    lines.append("| Инструмент | Статус | Время | Проверено | Найдено | Лог |")
    lines.append("|---|---|---|---:|---:|---|")
    for run in tool_runs:
        log_name = f"OSINT Hub/Attachments/{target_file}/{run_id}/{run.name.lower()}/run.log"
        log_link = wl(log_name, "лог", table=True)
        status = run.status
        if run.timed_out:
            status = f"timeout ({run.exit_code})"
        elif not run.ok:
            status = f"error ({run.exit_code})"
        checked = run.checked if run.checked else "—"
        lines.append(
            f"| {run.name} | {status} | {human_duration(run.duration)} "
            f"| {checked} | {run.findings} | {log_link} |"
        )
    lines.append("")

    errors = [run for run in tool_runs if not run.ok]
    if errors:
        lines.append("> [!warning] Ошибки инструментов")
        for run in errors:
            detail = run.error or (run.stderr.strip().splitlines()[-1] if run.stderr.strip() else "без подробностей")
            lines.append(f"> - **{run.name}**: {md_cell(detail, 300)}")
        lines.append("")

    if attachments:
        lines.append("## Сырые данные\n")
        for attachment in attachments:
            rel = attachment.relative_to(vault).with_suffix("").as_posix()
            lines.append(f"- {wl(rel, attachment.name)}")
        lines.append("")

    runs = list_runs(vault, target)
    if runs:
        lines.append("## История запусков\n")
        for meta in runs:
            path_obj = meta["_path"]
            rel = path_obj.relative_to(vault).with_suffix("").as_posix()
            label = format_dt(str(meta.get("started", "")))
            lines.append(f"- {wl(rel, label)}")
        lines.append("")

    path.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")
    return path


def write_account_notes(
    vault: Path,
    target: str,
    run_id: str,
    merged: list[MergedFinding],
    max_notes: int,
) -> dict[str, str]:
    links: dict[str, str] = {}
    target_file = safe_filename(target)
    used_stems: set[str] = set()
    for item in merged:
        if len(links) >= max_notes:
            break
        stem_base = safe_filename(f"{target_file} - {item.domain or item.site}")
        stem = stem_base
        counter = 2
        while stem.lower() in used_stems:
            stem = f"{stem_base}-{counter}"
            counter += 1
        used_stems.add(stem.lower())
        rel = f"OSINT Hub/Accounts/{stem}"
        links[item.key] = rel

        note = frontmatter({
            "type": "osint-account",
            "target": target,
            "site": item.site,
            "url": item.url,
            "domain": item.domain,
            "sources": sorted(item.sources),
            "confidence": item.confidence,
            "nsfw": item.nsfw,
            "tags": ["osint/account"] + (["osint/nsfw"] if item.nsfw else []),
        })
        body = [f"# {item.site} — {target}\n"]
        body.append(f"- **URL:** {md_link(item.url, item.url)}")
        body.append(f"- **Домен:** `{item.domain or '—'}`")
        sherlock_status = item.statuses.get("Sherlock")
        if sherlock_status is not None:
            body.append(f"- **HTTP (Sherlock):** `{sherlock_status}`")
        sherlock_time = item.response_times.get("Sherlock")
        if sherlock_time is not None:
            body.append(f"- **Время ответа (Sherlock):** {sherlock_time:.2f} с")
        body.append(f"- **Источники:** {', '.join(sorted(item.sources))}")
        body.append(f"- **Уверенность:** {confidence_ru(item.confidence)}")
        if item.categories:
            body.append(f"- **Категории:** {', '.join(sorted(item.categories))}")
        if item.nsfw:
            body.append("- **NSFW:** да")
        body.append(f"- **Цель:** {wl('OSINT Hub/Targets/' + target_file, target)}")
        body.append(f"- **Запуск:** {wl('OSINT Hub/Runs/' + run_id + ' ' + target_file, run_id)}")
        body.append("")
        if item.ids:
            body.append("## Извлечённые данные\n")
            body.append("| Поле | Значение | Источник |")
            body.append("|---|---|---|")
            for source, ids in item.ids.items():
                for key, value in ids.items():
                    body.append(f"| {md_cell(key, 80)} | {md_cell(value, 500)} | {md_cell(source, 40)} |")
            body.append("")
        if item.tags:
            tags_line = ", ".join(
                "#" + re.sub(r"[^\w/-]+", "-", tag)
                for tag in sorted(item.tags)
                if tag
            )
            body.append(f"**Теги:** {tags_line}")
            body.append("")
        path = vault / (rel + ".md")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(note + "\n".join(body).rstrip() + "\n", encoding="utf-8")
    return links


def write_run_note(
    vault: Path,
    target: str,
    target_type: str,
    run_id: str,
    started: datetime,
    tool_runs: list[ToolRun],
    merged: list[MergedFinding],
    extra_events: list[dict],
    attachments: list[Path],
    intel: dict | None = None,
) -> Path:
    target_file = safe_filename(target)
    path = vault / "OSINT Hub" / "Runs" / f"{run_id} {target_file}.md"
    total_duration = sum(run.duration for run in tool_runs)
    lines = [frontmatter({
        "type": "osint-run",
        "target": target,
        "target_type": target_type,
        "run_id": run_id,
        "started": started.isoformat(timespec="seconds"),
        "duration_s": int(total_duration),
        "tools": [run.name for run in tool_runs],
        "findings": len(merged),
        "tags": ["osint/run", f"osint/{target_type}"],
    })]
    lines.append(f"# Запуск: {target} — {started.strftime('%Y-%m-%d %H:%M')}\n")
    lines.append(f"- **Цель:** {wl('OSINT Hub/Targets/' + target_file, target)} ({target_label(target_type)})")
    lines.append(f"- **Найдено после слияния:** {len(merged)}")
    lines.append(f"- **Событий SpiderFoot (прочие):** {len(extra_events)}")
    lines.append(f"- **Суммарное время инструментов:** {human_duration(total_duration)}")
    lines.append("")
    lines.extend(intel_markdown(intel, "##"))
    lines.append("## Команды\n")
    for run in tool_runs:
        lines.append(f"### {run.name}\n")
        lines.append("```powershell")
        lines.append(subprocess.list2cmdline(run.command))
        lines.append("```")
        lines.append(f"- Статус: **{run.status}**, код: `{run.exit_code}`, время: {human_duration(run.duration)}")
        lines.append(f"- Найдено: {run.findings}")
        if run.checked:
            counts = ", ".join(f"{name}: {count}" for name, count in sorted(run.status_counts.items()))
            lines.append(f"- Проверено сайтов: {run.checked} ({counts})")
        if run.stderr.strip():
            tail = "\n".join(run.stderr.strip().splitlines()[-5:])
            lines.append("- Последние строки stderr:")
            lines.append("```text")
            lines.append(tail)
            lines.append("```")
        lines.append("")
    if attachments:
        lines.append("## Файлы\n")
        for attachment in attachments:
            rel = attachment.relative_to(vault).with_suffix("").as_posix()
            lines.append(f"- {wl(rel, attachment.name)}")
        lines.append("")
    path.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")
    return path


def rebuild_index(vault: Path) -> Path:
    targets = []
    for path in (vault / "OSINT Hub" / "Targets").glob("*.md"):
        meta, _ = read_frontmatter(path)
        if meta.get("type") != "osint-target":
            continue
        targets.append((meta, path))
    targets.sort(key=lambda pair: str(pair[0].get("updated", "")), reverse=True)

    runs = []
    for path in (vault / "OSINT Hub" / "Runs").glob("*.md"):
        meta, _ = read_frontmatter(path)
        if meta.get("type") == "osint-run":
            meta["_path"] = path
            runs.append(meta)
    runs.sort(key=lambda meta: str(meta.get("started", "")), reverse=True)

    lines = [frontmatter({
        "type": "osint-index",
        "updated": datetime.now().isoformat(timespec="seconds"),
        "tags": ["osint/index"],
    })]
    lines.append("# OSINT Hub\n")
    lines.append("Единая точка входа: Sherlock + Maigret + Blackbird + SpiderFoot + утечки.\n")
    lines.append("```powershell")
    lines.append("py E:\\osint\\osint_hub.py <цель>")
    lines.append("```")
    lines.append("")
    lines.append("## Цели\n")
    if targets:
        lines.append("| Цель | Тип | Обновлено | Найдено | Подтверждено |")
        lines.append("|---|---|---|---:|---:|")
        for meta, path in targets:
            rel = path.relative_to(vault).with_suffix("").as_posix()
            lines.append(
                f"| {wl(rel, str(meta.get('target', path.stem)), table=True)} "
                f"| {target_label(str(meta.get('target_type', 'username')))} "
                f"| {format_dt(str(meta.get('updated', '')))} "
                f"| {meta.get('found', 0)} | {meta.get('verified', 0)} |"
            )
    else:
        lines.append("Пока пусто. Запусти `py E:\\osint\\osint_hub.py <цель>`.\n")
    lines.append("")
    lines.append("## Последние запуски\n")
    if runs:
        for meta in runs[:30]:
            path = meta["_path"]
            rel = path.relative_to(vault).with_suffix("").as_posix()
            lines.append(
                f"- {wl(rel, format_dt(str(meta.get('started', ''))) + ' — ' + str(meta.get('target', '')))}"
                f" · найдено {meta.get('findings', 0)}"
            )
    else:
        lines.append("Запусков пока нет.")
    lines.append("")
    lines.append("## Источники\n")
    for name in SOURCES:
        lines.append(f"- {wl('OSINT Hub/Sources/' + name, name)}")
    lines.append("")
    path = vault / "OSINT Hub" / "00 Index.md"
    path.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# Основной сценарий
# ---------------------------------------------------------------------------

def collect(
    target: str,
    target_type: str,
    args: argparse.Namespace,
    config: dict,
    vault: Path,
    started: datetime,
    run_id: str,
) -> tuple[list[MergedFinding], list[ToolRun], list[dict], list[Path], dict | None]:
    target_file = safe_filename(target)
    attach_root = vault / "OSINT Hub" / "Attachments" / target_file / run_id
    attach_root.mkdir(parents=True, exist_ok=True)

    jobs: list[tuple[str, list[str], Path | None, Path, object | None]] = []

    if target_type == "username":
        if not args.no_sherlock:
            outdir = attach_root / "sherlock"
            outdir.mkdir(parents=True, exist_ok=True)
            command = [
                str(SHERLOCK_EXE), target,
                "--csv", "--print-all", "--no-color",
                "-fo", str(outdir),
            ]
            if config.get("sherlock_local", True):
                command.append("--local")
            if args.quick:
                command += ["--site", "GitHub", "--site", "Reddit"]
            jobs.append(("Sherlock", command, SHERLOCK_DIR, outdir, parse_sherlock))

        if not args.no_maigret:
            outdir = attach_root / "maigret"
            outdir.mkdir(parents=True, exist_ok=True)
            command = [
                str(MAIGRET_EXE), target,
                "--json", "ndjson", "--no-color", "--no-progressbar",
                "--timeout", "30", "-fo", str(outdir),
            ]
            if args.deep:
                command.append("-a")
            elif args.quick:
                command += ["--top-sites", "15"]
            else:
                command += ["--top-sites", str(args.top_sites)]
            jobs.append(("Maigret", command, MAIGRET_DIR, outdir, parse_maigret))

    if target_type in {"username", "email"} and not args.no_blackbird and blackbird_ready():
        outdir = attach_root / "blackbird"
        outdir.mkdir(parents=True, exist_ok=True)
        command = [
            str(BLACKBIRD_PY), str(BLACKBIRD_SCRIPT),
            "-u" if target_type == "username" else "-e", target,
            "--json", "--timeout", "15", "--max-concurrent-requests", "30",
        ]
        if (BLACKBIRD_DIR / "data" / "wmn-data.json").is_file():
            command.append("--no-update")
        if args.exclude_nsfw:
            command.append("--no-nsfw")
        jobs.append(("Blackbird", command, BLACKBIRD_DIR, outdir, parse_blackbird))

    if not args.no_spiderfoot:
        outdir = attach_root / "spiderfoot"
        outdir.mkdir(parents=True, exist_ok=True)
        command = [str(SPIDERFOOT_PY), "sf.py", "-s", target, "-o", "json", "-q"]
        if args.spiderfoot_modules:
            command += ["-m", args.spiderfoot_modules]
            if target_type == "username":
                command += ["-t", "USERNAME"]
            elif target_type == "email":
                command += ["-t", "EMAILADDR"]
            elif target_type == "phone":
                command += ["-t", "PHONE_NUMBER"]
            else:
                command += ["-t", "DOMAIN_NAME"]
        elif target_type == "username":
            command += ["-t", "USERNAME", "-m", "sfp_accounts"]
        elif target_type == "email":
            command += ["-t", "EMAILADDR", "-m", "sfp_accounts"]
        elif target_type == "phone":
            command += ["-t", "PHONE_NUMBER", "-m", "sfp_phone"]
        else:
            command += ["-t", "DOMAIN_NAME", "-u", "passive"]
        jobs.append(("SpiderFoot", command, SPIDERFOOT_DIR, outdir, parse_spiderfoot))

    if target_type in {"username", "email"} and not args.no_leaks and config.get("leaks", True):
        outdir = attach_root / "leaks"
        outdir.mkdir(parents=True, exist_ok=True)
        jobs.append(("Leaks", ["hudson-rock", "leakcheck", "hibp"], None, outdir, None))

    if not jobs:
        raise SystemExit("Все инструменты отключены — нечего запускать.")

    tool_runs: list[ToolRun] = []
    findings: list[Finding] = []
    extra_events: list[dict] = []
    leak_state: dict[str, dict] = {}

    def parse_run(run: ToolRun, parser) -> tuple[list[Finding], list[dict]]:
        if parser is parse_sherlock:
            return parse_sherlock(run, target), []
        if parser is parse_maigret:
            return parse_maigret(run, target), []
        if parser is parse_blackbird:
            return parse_blackbird(run, target), []
        if parser is parse_spiderfoot:
            return parse_spiderfoot(run)
        return [], []

    def execute(job):
        name, command, cwd, outdir, parser = job
        emit("tool_start", tool=name, command=subprocess.list2cmdline(command))

        if name == "Leaks":
            started_ts = time.monotonic()
            report = check_leaks(target, target_type, config)
            duration = time.monotonic() - started_ts
            leak_state["report"] = report
            responded = any(
                report[key]["status"] in {"ok", "empty"}
                for key in ("stealer", "breaches", "hibp")
            )
            error_text = "; ".join(report.get("errors") or [])
            run = ToolRun(
                name=name,
                command=command,
                ok=responded,
                timed_out=False,
                exit_code=0 if responded else 1,
                duration=duration,
                stdout="",
                stderr=error_text,
                outdir=outdir,
                findings=int(report.get("total") or 0),
                error="" if responded else error_text,
            )
            found, events = [], []
        else:
            before: set[Path] = set()
            start_ts = time.time()
            if name == "Blackbird":
                results_root = BLACKBIRD_DIR / "results"
                before = {path.resolve() for path in results_root.glob("**/*.json")} if results_root.is_dir() else set()
            run = run_tool(name, command, cwd, args.timeout, outdir)
            if name == "Blackbird":
                results_root = BLACKBIRD_DIR / "results"
                candidates = [
                    path for path in results_root.glob("**/*.json")
                    if path.resolve() not in before or path.stat().st_mtime >= start_ts - 2
                ] if results_root.is_dir() else []
                if candidates:
                    fresh = max(candidates, key=lambda path: path.stat().st_mtime)
                    shutil.copy2(fresh, outdir / "blackbird.json")
            found, events = parse_run(run, parser)
            run.findings = len(found)

        detail = ""
        if not run.ok:
            detail = run.error or (run.stderr.strip().splitlines()[-1] if run.stderr.strip() else "")
        emit(
            "tool_end",
            tool=name,
            status=run.status,
            duration=round(run.duration, 2),
            findings=run.findings,
            checked=run.checked,
            status_counts=run.status_counts,
            exit_code=run.exit_code,
            error=detail,
        )
        return run, found, events

    if config.get("parallel", True) and not args.sequential and len(jobs) > 1:
        with ThreadPoolExecutor(max_workers=len(jobs)) as pool:
            futures = {pool.submit(execute, job): job[0] for job in jobs}
            for future in as_completed(futures):
                run, found, events = future.result()
                tool_runs.append(run)
                findings.extend(found)
                extra_events.extend(events)
    else:
        for job in jobs:
            run, found, events = execute(job)
            tool_runs.append(run)
            findings.extend(found)
            extra_events.extend(events)

    order = ["Sherlock", "Maigret", "Blackbird", "SpiderFoot", "Leaks"]
    tool_runs.sort(key=lambda run: order.index(run.name) if run.name in order else 99)

    merged = merge_findings(findings)

    attachments: list[Path] = []
    for root, _, files in os.walk(attach_root):
        for filename in sorted(files):
            attachments.append(Path(root) / filename)

    return merged, tool_runs, extra_events, attachments, leak_state.get("report")


def main() -> int:
    config = load_config()

    parser = argparse.ArgumentParser(
        description="Единый запуск Sherlock + Maigret + Blackbird + SpiderFoot и проверки утечек.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("target", help="Никнейм, email, домен или телефон")
    parser.add_argument("--type", choices=["auto", "username", "email", "domain", "phone"], default="auto", help="Тип цели")
    parser.add_argument("--phone-region", default=config["phone_region"], help="Регион для номеров без +")
    parser.add_argument("--vault", default=config["vault"], help="Путь к Obsidian vault")
    parser.add_argument("--results", default=config["results"], help="Папка для машинного JSON")
    parser.add_argument("--timeout", type=int, default=config["timeout"], help="Таймаут на инструмент, секунды")
    parser.add_argument("--top-sites", type=int, default=config["maigret_top_sites"], help="Сколько сайтов проверять в Maigret")
    parser.add_argument("--deep", action="store_true", help="Maigret по всем сайтам (долго)")
    parser.add_argument("--quick", action="store_true", help="Быстрый прогон: Sherlock 2 сайта, Maigret топ-15")
    parser.add_argument("--sequential", action="store_true", help="Запускать инструменты последовательно")
    parser.add_argument("--no-sherlock", action="store_true", help="Не запускать Sherlock")
    parser.add_argument("--no-maigret", action="store_true", help="Не запускать Maigret")
    parser.add_argument("--no-blackbird", action="store_true", help="Не запускать Blackbird")
    parser.add_argument("--no-spiderfoot", action="store_true", help="Не запускать SpiderFoot")
    parser.add_argument("--no-leaks", action="store_true", help="Не проверять утечки")
    parser.add_argument("--spiderfoot-modules", help="Свои модули SpiderFoot через запятую")
    parser.add_argument("--exclude-nsfw", action="store_true", help="Не включать NSFW-сайты в заметки")
    parser.add_argument("--no-account-notes", action="store_true", help="Не создавать отдельные заметки аккаунтов")
    parser.add_argument("--max-account-notes", type=int, default=config["max_account_notes"], help="Максимум заметок аккаунтов")
    parser.add_argument("--open", action="store_true", help="Открыть заметку в Obsidian после запуска")
    parser.add_argument("--progress-json", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()

    progress_mode = bool(args.progress_json)
    set_progress(progress_mode)

    target = args.target.strip()
    if not target:
        parser.error("Пустая цель")

    target_type = (
        detect_target_type(target, args.phone_region)
        if args.type == "auto" else args.type
    )
    if target_type not in {"username", "email"}:
        args.no_sherlock = True
        args.no_maigret = True

    phone = phone_profile(target, args.phone_region) if target_type == "phone" else None
    if phone and not phone.get("valid"):
        parser.error(phone.get("error") or "Некорректный номер телефона")

    vault = Path(args.vault).expanduser().resolve()
    results_dir = Path(args.results).expanduser().resolve()
    ensure_vault(vault)
    write_sources(vault)
    results_dir.mkdir(parents=True, exist_ok=True)

    started = datetime.now()
    run_id = started.strftime("%Y-%m-%d_%H%M%S")
    target_file = safe_filename(target)

    if not progress_mode:
        print("=== OSINT Hub ===")
        print(f"Цель: {target} ({target_label(target_type)})")
        print(f"Vault: {vault}")
        print(f"Запуск: {run_id}")
        print()

    emit(
        "scan_start",
        target=target,
        target_type=target_type,
        run_id=run_id,
        started=started.isoformat(timespec="seconds"),
        vault=str(vault),
    )

    merged, tool_runs, extra_events, attachments, leak_report = collect(
        target, target_type, args, config, vault, started, run_id
    )
    intel = {
        "phone": phone,
        "leaks": leak_report,
    }

    excluded_nsfw = 0
    if args.exclude_nsfw:
        before = len(merged)
        merged = [item for item in merged if not item.nsfw]
        excluded_nsfw = before - len(merged)

    if not progress_mode:
        for run in tool_runs:
            print(f"[{run.name}] {run.status}, {human_duration(run.duration)}, найдено {run.findings}")
            if not run.ok:
                detail = run.error or (run.stderr.strip().splitlines()[-1] if run.stderr.strip() else "нет деталей")
                print(f"    ! {detail}")
        print()

    account_links: dict[str, str] = {}
    if not args.no_account_notes:
        account_links = write_account_notes(vault, target, run_id, merged, args.max_account_notes)

    run_path = write_run_note(
        vault=vault,
        target=target,
        target_type=target_type,
        run_id=run_id,
        started=started,
        tool_runs=tool_runs,
        merged=merged,
        extra_events=extra_events,
        attachments=attachments,
        intel=intel,
    )
    note_path = write_target_note(
        vault=vault,
        target=target,
        target_type=target_type,
        run_id=run_id,
        started=started,
        merged=merged,
        tool_runs=tool_runs,
        extra_events=extra_events,
        attachments=attachments,
        account_links=account_links,
        excluded_nsfw=excluded_nsfw,
        intel=intel,
    )
    index_path = rebuild_index(vault)

    finished_at = datetime.now()
    wall_duration = round((finished_at - started).total_seconds(), 1)

    def primary_status(item: MergedFinding) -> int | None:
        if item.statuses.get("Sherlock") is not None:
            return item.statuses["Sherlock"]
        return next((value for value in item.statuses.values() if value is not None), None)

    def primary_url_main(item: MergedFinding) -> str:
        return item.url_mains.get("Sherlock") or next(
            (value for value in item.url_mains.values() if value), ""
        )

    def source_details(item: MergedFinding) -> dict:
        return {
            source: {
                "site": item.names.get(source, ""),
                "url": item.urls.get(source, ""),
                "url_main": item.url_mains.get(source, ""),
                "http_status": item.statuses.get(source),
                "response_time_s": (
                    round(item.response_times[source], 3)
                    if item.response_times.get(source) is not None else None
                ),
                "exists": item.exists.get(source, ""),
            }
            for source in sorted(item.sources)
        }

    sherlock_run = next((run for run in tool_runs if run.name == "Sherlock"), None)
    sherlock_section = {
        "checked": sherlock_run.checked if sherlock_run else 0,
        "status_counts": sherlock_run.status_counts if sherlock_run else {},
        "rows": sherlock_run.rows if sherlock_run else [],
    }

    machine_result = {
        "target": target,
        "target_type": target_type,
        "run_id": run_id,
        "started": started.isoformat(timespec="seconds"),
        "finished": finished_at.isoformat(timespec="seconds"),
        "duration_s": wall_duration,
        "tools": [
            {
                "name": run.name,
                "status": run.status,
                "exit_code": run.exit_code,
                "duration_s": round(run.duration, 2),
                "findings": run.findings,
                "checked": run.checked,
                "status_counts": run.status_counts,
                "command": run.command,
            }
            for run in tool_runs
        ],
        "findings": [
            {
                "site": item.site,
                "url": item.url,
                "domain": item.domain,
                "sources": sorted(item.sources),
                "confidence": item.confidence,
                "category": sorted(item.categories),
                "nsfw": item.nsfw,
                "ids": item.ids,
                "http_status": primary_status(item),
                "url_main": primary_url_main(item),
                "response_time_s": (
                    round(item.response_times["Sherlock"], 3)
                    if item.response_times.get("Sherlock") is not None else None
                ),
                "details": source_details(item),
                "account_note": account_links.get(item.key, ""),
            }
            for item in merged
        ],
        "sherlock": sherlock_section,
        "extra_events": extra_events,
        "intel": intel,
    }
    result_path = results_dir / target_file / f"{run_id}.json"
    result_path.parent.mkdir(parents=True, exist_ok=True)
    result_path.write_text(json.dumps(machine_result, ensure_ascii=False, indent=2), encoding="utf-8")

    total = len(merged)
    verified = sum(1 for item in merged if item.verified)
    by_source = Counter()
    for item in merged:
        for source in item.sources:
            by_source[source] += 1

    emit(
        "scan_done",
        target=target,
        target_type=target_type,
        run_id=run_id,
        total=total,
        verified=verified,
        by_source=dict(by_source),
        excluded_nsfw=excluded_nsfw,
        tools=[
            {
                "name": run.name,
                "status": run.status,
                "duration": round(run.duration, 2),
                "findings": run.findings,
                "checked": run.checked,
                "status_counts": run.status_counts,
            }
            for run in tool_runs
        ],
        result_path=str(result_path),
        note_path=str(note_path),
        run_path=str(run_path),
        index_path=str(index_path),
        duration_s=round(sum(run.duration for run in tool_runs), 1),
        wall_duration_s=wall_duration,
    )

    if not progress_mode:
        print(f"Объединено: {total}, подтверждено 2+ источниками: {verified}")
        if excluded_nsfw:
            print(f"Исключено NSFW: {excluded_nsfw}")
        print(f"Заметка: {note_path}")
        print(f"Запуск: {run_path}")
        print(f"Индекс: {index_path}")
        print(f"JSON: {result_path}")

    if args.open and not progress_mode:
        try:
            uri = obsidian_uri(note_path)
            if uri:
                os.startfile(uri)  # type: ignore[attr-defined]
            else:
                os.startfile(str(note_path.parent))  # type: ignore[attr-defined]
                print(
                    "[!] Vault не зарегистрирован в Obsidian: открыл папку с заметкой.",
                    file=sys.stderr,
                )
        except Exception as exc:  # noqa: BLE001
            print(f"[!] Не удалось открыть Obsidian: {exc}", file=sys.stderr)

    return 0 if any(run.ok for run in tool_runs) else 1


if __name__ == "__main__":
    raise SystemExit(main())
