#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Локальная веб-панель OSINT Hub.

Запуск:
    py E:\\osint\\webui.py
Затем открой http://127.0.0.1:8787
"""

from __future__ import annotations

import argparse
import json
import mimetypes
import os
import queue
import re
import subprocess
import sys
import threading
import time
import uuid
import webbrowser
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

BASE = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE))

import osint_hub as hub  # noqa: E402

WEB_DIR = BASE / "web"
HUB_SCRIPT = BASE / "osint_hub.py"
HUB_DEFAULTS = hub.load_config()
DEFAULT_VAULT = Path(HUB_DEFAULTS["vault"])
DEFAULT_RESULTS = Path(HUB_DEFAULTS["results"])
MAX_BODY = 1_000_000
RUN_ID_RE = re.compile(r"^\d{4}-\d{2}-\d{2}_\d{6}$")
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}


# ---------------------------------------------------------------------------
# Состояние сканов
# ---------------------------------------------------------------------------

class BusyError(RuntimeError):
    pass


class Scan:
    def __init__(self, target: str, options: dict):
        self.id = uuid.uuid4().hex[:12]
        self.target = target
        self.options = options
        self.target_type = options.get("type", "auto")
        self.run_id = ""
        self.status = "starting"
        self.started = time.time()
        self.finished: float | None = None
        self.proc: subprocess.Popen | None = None
        self.result_path: str = ""
        self.note_path: str = ""
        self.run_path: str = ""
        self.index_path: str = ""
        self.summary: dict = {}
        self.error: str = ""
        self.stderr_tail: deque[str] = deque(maxlen=30)
        self.events: list[dict] = []
        self.subscribers: list[queue.Queue] = []
        self.lock = threading.Lock()

    def add_event(self, event: dict) -> None:
        with self.lock:
            index = len(self.events)
            self.events.append(event)
            subscribers = list(self.subscribers)
        for subscriber in subscribers:
            subscriber.put((index, event))

    def subscribe(self, after: int = -1) -> tuple[list[tuple[int, dict]], queue.Queue]:
        subscriber: queue.Queue = queue.Queue()
        with self.lock:
            backlog = [(i, event) for i, event in enumerate(self.events) if i > after]
            self.subscribers.append(subscriber)
        return backlog, subscriber

    def unsubscribe(self, subscriber: queue.Queue) -> None:
        with self.lock:
            if subscriber in self.subscribers:
                self.subscribers.remove(subscriber)

    @property
    def duration(self) -> float:
        return (self.finished or time.time()) - self.started

    def public(self) -> dict:
        return {
            "id": self.id,
            "status": self.status,
            "target": self.target,
            "target_type": self.target_type,
            "options": self.options,
            "run_id": self.run_id,
            "started": self.started,
            "duration": round(self.duration, 1),
            "result_path": self.result_path,
            "note_path": self.note_path,
            "run_path": self.run_path,
            "index_path": self.index_path,
            "summary": self.summary,
            "error": self.error,
            "stderr_tail": list(self.stderr_tail),
            "events": self.events[-120:],
        }


class Manager:
    def __init__(self, vault: Path, results: Path):
        self.vault = vault
        self.results = results
        self.scans: dict[str, Scan] = {}
        self.active: Scan | None = None
        self.lock = threading.Lock()

    # -- запуск ---------------------------------------------------------
    def build_command(self, target: str, options: dict) -> list[str]:
        target_type = options.get("type", "auto")
        mode = options.get("mode", "normal")
        tools = options.get("tools", {})
        command = [
            sys.executable,
            str(HUB_SCRIPT),
            target,
            "--vault", str(self.vault),
            "--results", str(self.results),
            "--progress-json",
        ]
        if target_type != "auto":
            command += ["--type", target_type]
        if mode == "quick":
            command.append("--quick")
        elif mode == "deep":
            command.append("--deep")
        if not tools.get("sherlock", True):
            command.append("--no-sherlock")
        if not tools.get("maigret", True):
            command.append("--no-maigret")
        if not tools.get("blackbird", True):
            command.append("--no-blackbird")
        if not tools.get("spiderfoot", True):
            command.append("--no-spiderfoot")
        if not tools.get("leaks", True):
            command.append("--no-leaks")
        if options.get("exclude_nsfw"):
            command.append("--exclude-nsfw")
        if not options.get("account_notes", True):
            command.append("--no-account-notes")
        try:
            timeout = int(options.get("timeout", 900))
            if timeout > 0:
                command += ["--timeout", str(timeout)]
            top_sites = int(options.get("top_sites", 500))
            if top_sites > 0:
                command += ["--top-sites", str(top_sites)]
        except (TypeError, ValueError):
            pass
        return command

    def start(self, target: str, options: dict) -> Scan:
        with self.lock:
            if self.active and self.active.status in {"starting", "running"}:
                raise BusyError("Уже идёт скан. Дождись завершения или останови его.")
            self._prune()
            scan = Scan(target, options)
            self.scans[scan.id] = scan
            self.active = scan

        command = self.build_command(target, options)
        env = os.environ.copy()
        env.update({
            "PYTHONIOENCODING": "utf-8",
            "PYTHONUTF8": "1",
            "NO_COLOR": "1",
            "TERM": "dumb",
        })
        creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) if os.name == "nt" else 0

        try:
            scan.proc = subprocess.Popen(
                command,
                cwd=str(BASE),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=env,
                creationflags=creationflags,
                bufsize=1,
            )
        except Exception as exc:  # noqa: BLE001
            scan.status = "error"
            scan.error = f"Не удалось запустить пайплайн: {exc}"
            scan.finished = time.time()
            scan.add_event({"event": "scan_error", "message": scan.error})
            with self.lock:
                self.active = None
            return scan

        scan.status = "running"
        scan.add_event({
            "event": "spawned",
            "target": target,
            "scan_id": scan.id,
            "command": subprocess.list2cmdline(command),
        })
        threading.Thread(target=self._read_stdout, args=(scan,), daemon=True).start()
        threading.Thread(target=self._read_stderr, args=(scan,), daemon=True).start()
        return scan

    def _read_stdout(self, scan: Scan) -> None:
        assert scan.proc and scan.proc.stdout
        try:
            for line in scan.proc.stdout:
                line = line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    continue
                self._handle_event(scan, event)
        finally:
            try:
                returncode = scan.proc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                returncode = None
            if scan.status not in {"done", "cancelled", "error"}:
                scan.status = "error" if returncode not in (0, None) else "done"
                scan.error = scan.error or f"Пайплайн завершился без события scan_done (код {returncode})."
                scan.add_event({
                    "event": "process_exit",
                    "code": returncode,
                    "message": scan.error,
                    "stderr": list(scan.stderr_tail),
                })
            scan.finished = scan.finished or time.time()
            with self.lock:
                if self.active is scan:
                    self.active = None

    def _read_stderr(self, scan: Scan) -> None:
        assert scan.proc and scan.proc.stderr
        for line in scan.proc.stderr:
            line = line.rstrip()
            if not line:
                continue
            scan.stderr_tail.append(line)
            if "Traceback" in line or "Error" in line or "error" in line:
                scan.add_event({"event": "log", "level": "error", "message": line[:600]})

    def _handle_event(self, scan: Scan, event: dict) -> None:
        name = event.get("event")
        if name == "scan_start":
            scan.run_id = str(event.get("run_id") or "")
            scan.target_type = str(event.get("target_type") or scan.target_type)
            scan.status = "running"
        elif name == "scan_done":
            scan.status = "done"
            scan.finished = time.time()
            scan.result_path = str(event.get("result_path") or "")
            scan.note_path = str(event.get("note_path") or "")
            scan.run_path = str(event.get("run_path") or "")
            scan.index_path = str(event.get("index_path") or "")
            scan.summary = {
                "total": event.get("total", 0),
                "verified": event.get("verified", 0),
                "by_source": event.get("by_source", {}),
                "excluded_nsfw": event.get("excluded_nsfw", 0),
                "duration_s": event.get("duration_s", 0),
                "wall_duration_s": event.get("wall_duration_s", 0),
                "tools": event.get("tools", []),
            }
        elif name == "scan_error":
            scan.status = "error"
            scan.error = str(event.get("message") or "Неизвестная ошибка")
            scan.finished = time.time()
        scan.add_event(event)

    # -- управление -----------------------------------------------------
    def cancel(self, scan_id: str) -> bool:
        scan = self.scans.get(scan_id)
        if not scan or scan.status not in {"starting", "running"}:
            return False
        scan.status = "cancelled"
        scan.finished = time.time()
        scan.error = "Скан остановлен пользователем."
        scan.add_event({"event": "scan_cancelled", "message": scan.error})
        if scan.proc and scan.proc.poll() is None:
            if os.name == "nt":
                subprocess.run(
                    ["taskkill", "/T", "/F", "/PID", str(scan.proc.pid)],
                    capture_output=True,
                    text=True,
                )
            else:
                scan.proc.kill()
        with self.lock:
            if self.active is scan:
                self.active = None
        return True

    def _prune(self) -> None:
        if len(self.scans) <= 25:
            return
        ordered = sorted(self.scans.values(), key=lambda item: item.started)
        for old in ordered[:10]:
            if old.status not in {"starting", "running"}:
                self.scans.pop(old.id, None)

    # -- результаты и история ------------------------------------------
    def scan_result(self, scan: Scan) -> dict | None:
        path = Path(scan.result_path) if scan.result_path else None
        if path and path.is_file():
            try:
                return json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                return None
        return None

    def history(self, limit: int = 50) -> list[dict]:
        items: list[dict] = []
        if not self.results.exists():
            return items
        for path in self.results.glob("*/*.json"):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            findings = data.get("findings") or []
            verified = sum(
                1 for finding in findings
                if len(finding.get("sources") or []) >= 2 or finding.get("confidence") == "high"
            )
            target = str(data.get("target") or "")
            run_id = str(data.get("run_id") or "")
            durations = [
                float(tool.get("duration_s") or 0)
                for tool in (data.get("tools") or [])
            ]
            duration = data.get("duration_s")
            if duration is None:
                duration = max(durations) if durations else 0
            note = self.vault / "OSINT Hub" / "Targets" / f"{hub.safe_filename(target)}.md"
            run_note = self.vault / "OSINT Hub" / "Runs" / f"{run_id} {hub.safe_filename(target)}.md"
            items.append({
                "target": target,
                "target_type": data.get("target_type", "username"),
                "run_id": run_id,
                "started": data.get("started", ""),
                "finished": data.get("finished", ""),
                "duration": round(float(duration or 0), 1),
                "total": len(findings),
                "verified": verified,
                "by_source": _count_sources(findings),
                "tools": [tool.get("name") for tool in (data.get("tools") or [])],
                "result_path": str(path),
                "note_path": str(note) if note.exists() else "",
                "run_path": str(run_note) if run_note.exists() else "",
            })
        items.sort(key=lambda item: str(item.get("started", "")), reverse=True)
        return items[:limit]

    def history_result(self, target: str, run_id: str) -> dict | None:
        if not RUN_ID_RE.match(run_id):
            return None
        safe_target = hub.safe_filename(target)
        path = (self.results / safe_target / f"{run_id}.json").resolve()
        try:
            path.relative_to(self.results.resolve())
        except ValueError:
            return None
        if not path.is_file():
            return None
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None


def _count_sources(findings: list[dict]) -> dict:
    counts: dict[str, int] = {}
    for finding in findings:
        for source in finding.get("sources") or []:
            counts[source] = counts.get(source, 0) + 1
    return counts


MANAGER: Manager | None = None
SERVER_STARTED = time.time()


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------

class Handler(BaseHTTPRequestHandler):
    server_version = "OSINTHub/1.0"

    def log_message(self, fmt: str, *args) -> None:  # noqa: A003
        if args and str(args[0]).startswith("/static/"):
            return
        sys.stderr.write("[web] " + (fmt % args) + "\n")

    # -- helpers --------------------------------------------------------
    def _json(self, payload, status: int = 200) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)

    def _error(self, message: str, status: int = 400) -> None:
        self._json({"error": message}, status)

    def _read_json(self) -> dict:
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype != "application/json":
            raise ValueError("Ожидался Content-Type: application/json")
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > MAX_BODY:
            raise ValueError("Пустой или слишком большой запрос")
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"Некорректный JSON: {exc}") from exc
        if not isinstance(data, dict):
            raise ValueError("Ожидался JSON-объект")
        return data

    def _local_request(self) -> bool:
        host = (self.headers.get("Host") or "").strip().lower()
        if not host:
            return False
        if host.startswith("["):
            end = host.find("]")
            hostname = host[1:end] if end != -1 else host[1:]
        else:
            hostname = host.rsplit(":", 1)[0]
        if hostname not in LOCAL_HOSTS:
            return False
        origin = self.headers.get("Origin")
        if origin:
            parsed = urlparse(origin)
            if parsed.hostname not in LOCAL_HOSTS:
                return False
            if parsed.port and parsed.port != self.server.server_port:
                return False
        return True

    def _serve_file(self, path: Path) -> None:
        root = WEB_DIR.resolve()
        try:
            resolved = path.resolve()
            resolved.relative_to(root)
        except (OSError, ValueError):
            self._error("Файл вне каталога web", 404)
            return
        if not resolved.is_file():
            self._error("Не найдено", 404)
            return
        ctype = mimetypes.guess_type(str(resolved))[0] or "application/octet-stream"
        body = resolved.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", ctype + ("; charset=utf-8" if ctype.startswith("text/") or ctype in {"application/javascript", "application/json"} else ""))
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        if ctype == "text/html":
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self'; style-src 'self'; "
                "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; "
                "base-uri 'none'; form-action 'self'",
            )
        self.end_headers()
        self.wfile.write(body)

    # -- GET ------------------------------------------------------------
    def do_GET(self) -> None:  # noqa: N802
        assert MANAGER is not None
        if not self._local_request():
            self._error("Доступ только с этого компьютера", 403)
            return
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)

        if path == "/":
            self._serve_file(WEB_DIR / "index.html")
            return
        if path.startswith("/static/"):
            self._serve_file(WEB_DIR / path[len("/static/"):])
            return
        if path == "/api/health":
            self._json({"ok": True, "uptime": round(time.time() - SERVER_STARTED, 1)})
            return
        if path == "/api/config":
            active = MANAGER.active
            self._json({
                "vault": str(MANAGER.vault),
                "results": str(MANAGER.results),
                "active_scan": active.public() if active and active.status in {"starting", "running"} else None,
                "defaults": {
                    "mode": "normal",
                    "timeout": 900,
                    "top_sites": 500,
                    "account_notes": True,
                    "exclude_nsfw": False,
                    "phone_region": HUB_DEFAULTS.get("phone_region", "RU"),
                },
                "tools_available": {
                    "sherlock": (BASE / "sherlock" / ".venv" / "Scripts" / "sherlock.exe").is_file(),
                    "maigret": (BASE / "maigret" / ".venv" / "Scripts" / "maigret.exe").is_file(),
                    "blackbird": hub.blackbird_ready(),
                    "spiderfoot": (BASE / "spiderfoot" / ".venv" / "Scripts" / "python.exe").is_file(),
                    "leaks": True,
                    "phone": hub.phonenumbers is not None,
                },
            })
            return
        if path == "/api/history":
            self._json({"items": MANAGER.history()})
            return
        if path == "/api/result":
            target = (query.get("target") or [""])[0]
            run_id = (query.get("run") or [""])[0]
            result = MANAGER.history_result(target, run_id)
            if result is None:
                self._error("Результат не найден", 404)
            else:
                self._json(result)
            return

        match = re.match(r"^/api/scan/([a-f0-9]+)(/result|/events)?$", path)
        if match:
            scan = MANAGER.scans.get(match.group(1))
            if not scan:
                self._error("Скан не найден", 404)
                return
            if match.group(2) == "/events":
                self._stream(scan)
            elif match.group(2) == "/result":
                result = MANAGER.scan_result(scan)
                if result is None:
                    self._error("Результат ещё не готов", 404)
                else:
                    self._json(result)
            else:
                self._json(scan.public())
            return

        self._error("Не найдено", 404)

    # -- POST -----------------------------------------------------------
    def do_POST(self) -> None:  # noqa: N802
        assert MANAGER is not None
        if not self._local_request():
            self._error("Запрос с чужого источника отклонён", 403)
            return
        parsed = urlparse(self.path)
        path = parsed.path
        try:
            if path == "/api/scan":
                payload = self._read_json()
                target = str(payload.get("target") or "").strip()
                if not target or len(target) > 200 or "\n" in target or "\r" in target:
                    raise ValueError("Укажи цель: ник, email или домен")
                options = {
                    "type": payload.get("type", "auto"),
                    "mode": payload.get("mode", "normal"),
                    "tools": payload.get("tools") or {},
                    "timeout": payload.get("timeout", 900),
                    "top_sites": payload.get("top_sites", 500),
                    "exclude_nsfw": bool(payload.get("exclude_nsfw")),
                    "account_notes": bool(payload.get("account_notes", True)),
                }
                if options["type"] not in {"auto", "username", "email", "domain", "phone"}:
                    raise ValueError("Неизвестный тип цели")
                if options["mode"] not in {"quick", "normal", "deep"}:
                    raise ValueError("Неизвестный режим")
                if options["type"] == "phone":
                    profile = hub.phone_profile(target, HUB_DEFAULTS.get("phone_region", "RU"))
                    if not profile.get("valid"):
                        raise ValueError(profile.get("error") or "Некорректный номер телефона")
                if not any(options["tools"].get(name, True) for name in ("sherlock", "maigret", "blackbird", "spiderfoot", "leaks")):
                    raise ValueError("Включи хотя бы один инструмент")
                scan = MANAGER.start(target, options)
                self._json({"scan": scan.public()}, 202)
                return

            match = re.match(r"^/api/scan/([a-f0-9]+)/cancel$", path)
            if match:
                if MANAGER.cancel(match.group(1)):
                    self._json({"ok": True})
                else:
                    self._error("Скан уже завершён", 409)
                return

            if path == "/api/open":
                payload = self._read_json()
                kind = str(payload.get("kind") or "note")
                raw_path = str(payload.get("path") or "").strip()
                self._open(kind, raw_path)
                return

            self._error("Не найдено", 404)
        except BusyError as exc:
            self._error(str(exc), 409)
        except ValueError as exc:
            self._error(str(exc), 400)
        except Exception as exc:  # noqa: BLE001
            self._error(f"Внутренняя ошибка: {exc}", 500)

    # -- open -----------------------------------------------------------
    def _open(self, kind: str, raw_path: str) -> None:
        assert MANAGER is not None
        if not raw_path:
            raise ValueError("Пустой путь")
        path = Path(raw_path)
        if not path.is_absolute():
            path = MANAGER.vault / path
        path = path.resolve()
        allowed = [MANAGER.vault.resolve(), MANAGER.results.resolve()]
        if not any(_is_relative(path, root) for root in allowed):
            raise ValueError("Путь вне vault/results")
        if kind in {"note", "run", "account"}:
            if not path.is_file():
                raise ValueError("Заметка не найдена")
            uri = hub.obsidian_uri(path)
            if uri:
                os.startfile(uri)  # type: ignore[attr-defined]
                self._json({"ok": True})
                return
            os.startfile(str(path.parent))  # type: ignore[attr-defined]
            raise ValueError(
                "Vault не найден в Obsidian. Открыл папку с заметкой: "
                "добавь её как vault в Obsidian."
            )
        else:
            target = path if path.is_dir() else path.parent
            if not target.exists():
                raise ValueError("Папка не найдена")
            os.startfile(str(target))  # type: ignore[attr-defined]
        self._json({"ok": True})

    # -- SSE ------------------------------------------------------------
    def _stream(self, scan: Scan) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()

        last_id = -1
        header = self.headers.get("Last-Event-ID")
        if header:
            try:
                last_id = int(header)
            except ValueError:
                last_id = -1

        backlog, subscriber = scan.subscribe(last_id)
        try:
            for index, event in backlog:
                self._sse_write(index, event)
            while True:
                try:
                    index, event = subscriber.get(timeout=15)
                except queue.Empty:
                    self.wfile.write(b": ping\n\n")
                    self.wfile.flush()
                    if scan.status in {"done", "error", "cancelled"}:
                        break
                    continue
                self._sse_write(index, event)
                if event.get("event") in {"scan_done", "process_exit", "scan_cancelled", "scan_error"}:
                    break
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            scan.unsubscribe(subscriber)

    def _sse_write(self, index: int, event: dict) -> None:
        payload = json.dumps(event, ensure_ascii=False)
        self.wfile.write(f"id: {index}\ndata: {payload}\n\n".encode("utf-8"))
        self.wfile.flush()


def _is_relative(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# Запуск
# ---------------------------------------------------------------------------

def main() -> int:
    parser = argparse.ArgumentParser(description="Локальная веб-панель OSINT Hub")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--vault", default=str(DEFAULT_VAULT))
    parser.add_argument("--results", default=str(DEFAULT_RESULTS))
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()

    global MANAGER
    vault = Path(args.vault).expanduser().resolve()
    results = Path(args.results).expanduser().resolve()
    vault.mkdir(parents=True, exist_ok=True)
    results.mkdir(parents=True, exist_ok=True)
    MANAGER = Manager(vault, results)

    hub.ensure_vault(vault)
    hub.write_sources(vault)

    server = None
    port = args.port
    for candidate in range(args.port, args.port + 15):
        try:
            server = ThreadingHTTPServer(("127.0.0.1", candidate), Handler)
            port = candidate
            break
        except OSError:
            continue
    if server is None:
        print(f"Не удалось занять порт {args.port}–{args.port + 14}", file=sys.stderr, flush=True)
        return 1
    server.daemon_threads = True
    url = f"http://127.0.0.1:{port}/"
    print(f"OSINT Hub web: {url}", flush=True)
    print(f"Vault: {vault}", flush=True)
    print("Ctrl+C — остановить.", flush=True)
    if not args.no_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        print("\nОстановка...")
    finally:
        if MANAGER.active and MANAGER.active.proc and MANAGER.active.proc.poll() is None:
            if os.name == "nt":
                subprocess.run(
                    ["taskkill", "/T", "/F", "/PID", str(MANAGER.active.proc.pid)],
                    capture_output=True,
                    text=True,
                )
            else:
                MANAGER.active.proc.kill()
        server.shutdown()
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
