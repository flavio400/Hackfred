from __future__ import annotations

import os
import shutil
import signal
import subprocess
import threading
from contextvars import ContextVar
from pathlib import Path

from app.config import settings

# mcp/recon.py → backend/app/outputs
OUTPUT_DIR = Path(__file__).resolve().parent.parent / "backend" / "app" / "outputs"
OUTPUT_FILE_MAX_CHARS = 20_000
OUTPUT_DIR_MAX_FILES_READ = 20


def _resolve_output_path(raw: str | None, default_name: str | None = None) -> str | None:
    if not raw and not default_name:
        return None
    name = Path(raw or "").name or default_name
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    return str(OUTPUT_DIR / name)


def _read_output_file(path: str | None, max_chars: int = OUTPUT_FILE_MAX_CHARS) -> dict | None:
    if not path:
        return None
    p = Path(path)
    if p.is_dir():
        files = sorted(f for f in p.rglob("*") if f.is_file())
        contents: dict[str, str] = {}
        for f in files[:OUTPUT_DIR_MAX_FILES_READ]:
            try:
                text = f.read_text(errors="replace")
            except OSError as e:
                contents[str(f)] = f"<errore lettura: {e}>"
                continue
            if len(text) > max_chars:
                text = text[:max_chars] + f"\n[...troncato: {len(text)} caratteri totali]"
            contents[str(f)] = text
        return {
            "dir": str(p),
            "file_count": len(files),
            "files": contents,
            **({"note": f"{len(files) - OUTPUT_DIR_MAX_FILES_READ} file non letti oltre il limite"}
               if len(files) > OUTPUT_DIR_MAX_FILES_READ else {}),
        }
    try:
        text = p.read_text(errors="replace")
    except OSError as e:
        return {"path": str(p), "error": f"file non leggibile: {e}"}
    return {
        "path": str(p),
        "size_chars": len(text),
        "content": text[:max_chars],
        "truncated": len(text) > max_chars,
    }

SECLISTS_DIR = settings.seclists_dir

SECLISTS_WORDLISTS: dict[str, str] = {
    "dirs_small": "Discovery/Web-Content/common.txt",
    "dirs": "Discovery/Web-Content/raft-medium-directories.txt",
    "dirs_big": "Discovery/Web-Content/directory-list-2.3-medium.txt",
    "files": "Discovery/Web-Content/raft-medium-files.txt",
    "api": "Discovery/Web-Content/api/api-endpoints.txt",
    "subdomains": "Discovery/DNS/subdomains-top1million-5000.txt",
    "subdomains_20k": "Discovery/DNS/subdomains-top1million-20000.txt",
    "subdomains_110k": "Discovery/DNS/subdomains-top1million-110000.txt",
    "params": "Discovery/Web-Content/burp-parameter-names.txt",
    "resolvers": "Miscellaneous/dns-resolvers.txt",
}


def _resolve_wordlist(
    value: str | None,
    default_alias: str | None = None,
    strict: bool = True,
) -> tuple[str | None, dict | None]:
    
    raw = (value or "").strip() or None
    key = raw
    if key is None and default_alias:
        key = default_alias
    if key is None:
        return None, None
    tried: list[str] = []
    candidates: list[str] = []
    if key in SECLISTS_WORDLISTS:
        candidates.append(os.path.join(SECLISTS_DIR, SECLISTS_WORDLISTS[key]))
    else:
        rel = key[len("seclists:"):] if key.lower().startswith("seclists:") else key
        candidates.append(os.path.expanduser(rel))
        if not os.path.isabs(rel):
            candidates.append(os.path.join(SECLISTS_DIR, rel.lstrip("/")))
    for c in candidates:
        tried.append(c)
        if os.path.isfile(c):
            return c, None
    if not strict and raw is not None:
        return raw, None
    hint = ""
    if not os.path.isdir(SECLISTS_DIR):
        hint = f" SECLISTS_DIR ('{SECLISTS_DIR}') non esiste: imposta la env var SECLISTS_DIR."
    return None, {
        "ok": False,
        "error": (
            f"wordlist '{key}' non trovata. Path provati: {', '.join(tried)}. "
            f"Alias disponibili: {', '.join(sorted(SECLISTS_WORDLISTS))}.{hint}"
        ),
    }


_manual_run_id: ContextVar[str | None] = ContextVar("manual_run_id", default=None)
_procs: dict[str, subprocess.Popen] = {}
_procs_lock = threading.Lock()


def set_manual_run_id(run_id: str | None):
    return _manual_run_id.set(run_id)


def reset_manual_run_id(token) -> None:
    _manual_run_id.reset(token)


def kill_manual_process(run_id: str) -> bool:
    with _procs_lock:
        proc = _procs.pop(run_id, None)
    if proc is None or proc.poll() is not None:
        return False
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.terminate()
        except Exception:  # noqa: BLE001
            pass
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            try:
                proc.kill()
            except Exception:  # noqa: BLE001
                pass
    return True


def _register_proc(proc: subprocess.Popen) -> str | None:
    run_id = _manual_run_id.get()
    if run_id:
        with _procs_lock:
            _procs[run_id] = proc
    return run_id


def _unregister_proc(run_id: str | None) -> None:
    if run_id:
        with _procs_lock:
            _procs.pop(run_id, None)


RECON_TOOL_MEMORY_MAX = os.getenv("RECON_TOOL_MEMORY_MAX", "4G")
_memory_cap_available: bool | None = None


def _memory_cap_usable() -> bool:
    global _memory_cap_available
    if _memory_cap_available is None:
        _memory_cap_available = shutil.which("systemd-run") is not None
        if not _memory_cap_available:
            pass
    return _memory_cap_available


def _with_memory_limit(cmd: list[str]) -> list[str]:
    if not _memory_cap_usable():
        return cmd
    return [
        "systemd-run", "--quiet", "--scope", "--user", "--collect",
        "-p", f"MemoryMax={RECON_TOOL_MEMORY_MAX}",
        "-p", "MemorySwapMax=0",
        "--",
        *cmd,
    ]


def _communicate(proc: subprocess.Popen, timeout: int | None, stdin_data: str | None = None) -> dict:
    run_id = _register_proc(proc)
    cmd_str = " ".join(proc.args) if isinstance(proc.args, (list, tuple)) else str(proc.args)
    try:
        stdout, stderr = proc.communicate(input=stdin_data, timeout=timeout or settings.tool_timeout_seconds)
        return {
            "ok": proc.returncode == 0,
            "returncode": proc.returncode,
            "stdout": (stdout or "")[-20000:],
            "stderr": (stderr or "")[-4000:],
            "cmd": cmd_str,
        }
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            try:
                proc.kill()
            except Exception:  # noqa: BLE001
                pass
        try:
            proc.wait(timeout=2)
        except Exception:  # noqa: BLE001
            pass
        return {"ok": False, "error": "timeout", "cmd": cmd_str}
    except Exception as e:  # noqa: BLE001
        if run_id and _manual_run_id.get() == run_id:
            return {"ok": False, "error": "cancelled", "cmd": cmd_str}
        return {"ok": False, "error": str(e), "cmd": cmd_str}
    finally:
        _unregister_proc(run_id)


def _run(cmd: list[str], timeout: int | None = None, output_files: list[str] | None = None) -> dict:
    binary = cmd[0]
    if shutil.which(binary) is None:
        return {
            "ok": False,
            "error": f"Binario '{binary}' non trovato nel PATH. Installalo per abilitare questo tool.",
            "cmd": " ".join(cmd),
        }
    wrapped = _with_memory_limit(cmd)
    try:
        proc = subprocess.Popen(
            wrapped,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        result = _communicate(proc, timeout)
        if output_files:
            read_back: dict[str, dict] = {}
            for p in output_files:
                entry = _read_output_file(p)
                if entry is not None:
                    read_back[p] = entry
            if read_back:
                result["output_files"] = read_back
        return result
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": str(e), "cmd": " ".join(wrapped)}


def _flag(cmd: list[str], flag: str, value) -> None:
    if value is None and flag in _UA_FLAGS_UNAMBIGUOUS:
        value = settings.default_user_agent
    if value is None or value is False:
        return
    if value is True:
        cmd.append(flag)
        return
    if isinstance(value, (list, tuple)):
        if not value:
            return
        value = ",".join(str(v) for v in value)
    cmd.extend([flag, str(value)])


def _repeat_flag(cmd: list[str], flag: str, values: list[str] | None) -> None:
    for v in values or []:
        cmd.extend([flag, v])


# PROMPT SC (PARTE 1 + PARTE 2): User-Agent globale e iniezione identità note
_UA_FLAGS_UNAMBIGUOUS = {"--user-agent", "-ua", "-U"}



def _identity_for_targets(targets: list[str]) -> dict | None:
    from app.store import store  # noqa: PLC0415 - import lazy, vedi docstring

    chosen: dict | None = None
    for t in targets:
        ident = store.resolve_identity_for_target(t)
        if ident is None:
            return None
        if chosen is None:
            chosen = ident
        elif chosen.get("id") != ident.get("id"):
            return None
    return chosen


def _identity_cookie_value(ident: dict | None) -> str | None:
    if not ident:
        return None
    cookies = ident.get("cookies") or {}
    if not cookies:
        return None
    return "; ".join(f"{k}={v}" for k, v in cookies.items())


def _identity_headers(targets: list[str], user_agent, cookie) -> list[str]:
    headers: list[str] = []
    ua = user_agent or settings.default_user_agent
    headers.append(f"User-Agent: {ua}")
    ident = _identity_for_targets(targets)
    cookie_value = cookie or _identity_cookie_value(ident)
    if cookie_value:
        headers.append(f"Cookie: {cookie_value}")
    return headers


def _merge_header(values: list[str] | None, name: str, value: str) -> list[str]:
    out = list(values or [])
    if not any(h.lower().startswith(name.lower() + ":") for h in out):
        out.append(f"{name}: {value}")
    return out


def run_subdomain_enum(domain: str) -> dict:
    return _run(["subfinder", "-d", domain, "-silent"])


def run_httpx_probe(
    targets: list[str],
    user_agent: str | None = None,
    cookie: str | None = None,
) -> dict:
    
    stdin_data = "\n".join(targets)
    binary = "httpx-pd"
    if shutil.which(binary) is None:
        return {"ok": False, "error": f"Binario '{binary}' non trovato nel PATH."}
    cmd = _with_memory_limit([binary, "-silent", "-title", "-status-code", "-tech-detect"])
    _repeat_flag(cmd, "-H", _identity_headers(targets, user_agent, cookie))
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        return _communicate(proc, settings.tool_timeout_seconds, stdin_data=stdin_data)
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": str(e)}


def run_port_scan(target: str, ports: str = "top1000") -> dict:
    port_arg = ["--top-ports", "1000"] if ports == "top1000" else ["-p", ports]
    return _run(["nmap", "-Pn", "-sV", *port_arg, target])


def run_secret_scan(path_or_git_url: str) -> dict:
    if path_or_git_url.startswith(("http://", "https://", "git@")):
        return _run(["trufflehog", "git", path_or_git_url, "--json"])
    return _run(["trufflehog", "filesystem", path_or_git_url, "--json"])



def run_naabu(
    host: str | None = None,
    list_file: str | None = None,
    exclude_hosts: str | None = None,
    exclude_file: str | None = None,
    port: str | None = None,
    top_ports: str | None = None,
    exclude_ports: str | None = None,
    ports_file: str | None = None,
    port_threshold: int | None = None,
    exclude_cdn: bool = False,
    display_cdn: bool = False,
    rate: int | None = None,
    c: int | None = None,
    scan_type: str | None = None,
    scan_all_ips: bool = False,
    source_ip: str | None = None,
    timeout: int | None = None,
    retries: int | None = None,
    warmup_time: int | None = None,
    verify: bool = False,
    passive: bool = False,
) -> dict:
    cmd = ["naabu"]
    _flag(cmd, "-host", host)
    _flag(cmd, "-list", list_file)
    _flag(cmd, "-exclude-hosts", exclude_hosts)
    _flag(cmd, "-exclude-file", exclude_file)
    _flag(cmd, "-port", port)
    _flag(cmd, "-top-ports", top_ports)
    _flag(cmd, "-exclude-ports", exclude_ports)
    _flag(cmd, "-ports-file", ports_file)
    _flag(cmd, "-port-threshold", port_threshold)
    _flag(cmd, "-exclude-cdn", exclude_cdn)
    _flag(cmd, "-display-cdn", display_cdn)
    _flag(cmd, "-rate", rate)
    _flag(cmd, "-c", c)
    _flag(cmd, "-scan-type", scan_type)
    _flag(cmd, "-scan-all-ips", scan_all_ips)
    _flag(cmd, "-source-ip", source_ip)
    _flag(cmd, "-timeout", timeout)
    _flag(cmd, "-retries", retries)
    _flag(cmd, "-warm-up-time", warmup_time)
    _flag(cmd, "-verify", verify)
    _flag(cmd, "-passive", passive)
    cmd += ["-silent", "-json"]
    return _run(cmd)



def run_katana(
    url: str | None = None,
    list_file: str | None = None,
    resolvers: list[str] | None = None,
    depth: int | None = None,
    js_crawl: bool = False,
    jsluice: bool = False,
    crawl_duration: str | None = None,
    known_files: str | None = None,
    max_response_size: int | None = None,
    timeout: int | None = None,
    retry: int | None = None,
    automatic_form_fill: bool = False,
    form_extraction: bool = False,
    proxy: str | None = None,
    headers: list[str] | None = None,
    strategy: str | None = None,
    ignore_query_params: bool = False,
    exclude: list[str] | None = None,
    headless: bool = False,
    system_chrome: bool = False,
    show_browser: bool = False,
    output_file: str | None = None,
) -> dict:
    cmd = ["katana"]
    _flag(cmd, "-u", url)
    _flag(cmd, "-list", list_file)
    _flag(cmd, "-resolvers", resolvers)
    _flag(cmd, "-depth", depth)
    _flag(cmd, "-js-crawl", js_crawl)
    _flag(cmd, "-jsluice", jsluice)
    _flag(cmd, "-crawl-duration", crawl_duration)
    _flag(cmd, "-known-files", known_files)
    _flag(cmd, "-max-response-size", max_response_size)
    _flag(cmd, "-timeout", timeout)
    _flag(cmd, "-retry", retry)
    _flag(cmd, "-automatic-form-fill", automatic_form_fill)
    _flag(cmd, "-form-extraction", form_extraction)
    _flag(cmd, "-proxy", proxy)
    headers = _merge_header(headers, "User-Agent", settings.default_user_agent)
    if url:
        cookie_hdr = _identity_cookie_value(_identity_for_targets([url]))
        if cookie_hdr:
            headers = _merge_header(headers, "Cookie", cookie_hdr)
    _repeat_flag(cmd, "-H", headers)
    _flag(cmd, "-strategy", strategy)
    _flag(cmd, "-ignore-query-params", ignore_query_params)
    _flag(cmd, "-exclude", exclude)
    _flag(cmd, "-headless", headless)
    _flag(cmd, "-system-chrome", system_chrome)
    _flag(cmd, "-show-browser", show_browser)
    output_path = _resolve_output_path(output_file, default_name="katana_output.jsonl")
    _flag(cmd, "-output", output_path)
    cmd += ["-silent", "-jsonl"]
    return _run(cmd, output_files=[output_path] if output_path else None)



def run_dirsearch(
    url: str,
    extensions: list[str] | None = None,
    wordlist: str | None = None,
    threads: int | None = None,
    recursive: bool = False,
    recursion_depth: int | None = None,
    recursion_status: str | None = None,
    exclude_status: str | None = None,
    include_status: str | None = None,
    exclude_sizes: str | None = None,
    exclude_text: str | None = None,
    exclude_regex: str | None = None,
    timeout: int | None = None,
    delay: float | None = None,
    headers: list[str] | None = None,
    user_agent: str | None = None,
    random_agent: bool = False,
    follow_redirects: bool = False,
    force_extensions: bool = False,
    cookie: str | None = None,
    output_file: str | None = None,
    output_format: str | None = None,
) -> dict:
    
    if wordlist:
        wordlist, wl_err = _resolve_wordlist(wordlist)
        if wl_err:
            return wl_err
    else:
        candidates: list[str] = []
        default_wl = getattr(settings, "dirsearch_default_wordlist", "")
        if default_wl:
            candidates.append(default_wl)
        candidates += [
            os.path.join(SECLISTS_DIR, SECLISTS_WORDLISTS["dirs"]),
            os.path.join(SECLISTS_DIR, SECLISTS_WORDLISTS["dirs_small"]),
            "/usr/share/wordlists/dirsearch/db/dicc.txt",
            "/usr/share/dirsearch/db/dicc.txt",
            "/usr/share/wordlists/dirb/common.txt",
        ]
        for cand in candidates:
            if cand and os.path.isfile(cand):
                wordlist = cand
                break
        else:
            return {
                "ok": False,
                "error": (
                    "nessuna wordlist trovata per dirsearch: passa 'wordlist' "
                    "(alias SecLists, path relativo a SecLists o path esistente) "
                    "o imposta SECLISTS_DIR / DIRSEARCH_DEFAULT_WORDLIST. Path provati: "
                    + ", ".join(c for c in candidates if c)
                ),
            }
    cmd = ["dirsearch", "-u", url]
    _flag(cmd, "-e", extensions)
    _flag(cmd, "-w", wordlist)
    _flag(cmd, "-t", threads)
    _flag(cmd, "-r", recursive)
    _flag(cmd, "--recursion-depth", recursion_depth)
    _flag(cmd, "--recursion-status", recursion_status)
    _flag(cmd, "-x", exclude_status)
    _flag(cmd, "-i", include_status)
    _flag(cmd, "--exclude-sizes", exclude_sizes)
    _flag(cmd, "--exclude-text", exclude_text)
    _flag(cmd, "--exclude-regex", exclude_regex)
    _flag(cmd, "--timeout", timeout)
    _flag(cmd, "--delay", delay)
    _repeat_flag(cmd, "-H", headers)
    _flag(cmd, "--user-agent", user_agent)
    _flag(cmd, "--random-agent", random_agent)
    _flag(cmd, "-F", follow_redirects)
    _flag(cmd, "-f", force_extensions)
    if cookie is None and url:
        cookie = _identity_cookie_value(_identity_for_targets([url]))
    _flag(cmd, "-c", cookie)
    output_path = _resolve_output_path(output_file, default_name="dirsearch_output.json")
    _flag(cmd, "-o", output_path)
    _flag(cmd, "--format", output_format)
    return _run(cmd, output_files=[output_path] if output_path else None)



def run_netcat_probe(
    target: str,
    port: int,
    udp: bool = False,
    scan_only: bool = True,
    verbose: bool = True,
    wait_seconds: int = 5,
) -> dict:
    cmd = ["nc"]
    _flag(cmd, "-u", udp)
    _flag(cmd, "-v", verbose)
    _flag(cmd, "-z", scan_only)
    cmd += ["-w", str(wait_seconds), target, str(port)]
    return _run(cmd, timeout=wait_seconds + 5)


# BBOT — OSINT/recon modulare (blacklanternsecurity)

_BBOT_FORBIDDEN_PRESETS = {"kitchen-sink"}


def run_bbot(
    targets: list[str],
    whitelist: list[str] | None = None,
    blacklist: list[str] | None = None,
    strict_scope: bool = False,
    name: str | None = None,
    modules: list[str] | None = None,
    exclude_modules: list[str] | None = None,
    flags: list[str] | None = None,
    require_flags: list[str] | None = None,
    exclude_flags: list[str] | None = None,
    preset: list[str] | None = None,
    config: list[str] | None = None,
    output_dir: str | None = None,
    output_modules: list[str] | None = None,
    json_output: bool = True,
    allow_deadly: bool = False,
    verbose: bool = False,
    debug: bool = False,
    silent: bool = False,
    force: bool = False,
    yes: bool = True,
    dry_run: bool = False,
    proxy: str | None = None,
    custom_headers: list[str] | None = None,
    custom_cookies: list[str] | None = None,
    user_agent: str | None = None,
    fast_mode: bool = False,
    exclude_cdn: bool = False,
) -> dict:
    
    for p in preset or []:
        if p.strip().lower() in _BBOT_FORBIDDEN_PRESETS:
            return {
                "ok": False,
                "error": (
                    f"Preset '{p}' non consentito da questo assistente (troppo ampio/aggressivo). "
                    "Specifica moduli, flag o preset più mirati (es. flags=['subdomain-enum'])."
                ),
            }

    cmd = ["bbot"]
    _flag(cmd, "-t", targets)
    _flag(cmd, "-w", whitelist)
    _flag(cmd, "-b", blacklist)
    _flag(cmd, "--strict-scope", strict_scope)
    _flag(cmd, "-n", name)
    _flag(cmd, "-m", modules)
    _flag(cmd, "-em", exclude_modules)
    _flag(cmd, "-f", flags)
    _flag(cmd, "-rf", require_flags)
    _flag(cmd, "-ef", exclude_flags)
    _flag(cmd, "-p", preset)
    _flag(cmd, "-c", config)
    output_dir_path = _resolve_output_path(output_dir, default_name="bbot_output")
    _flag(cmd, "-o", output_dir_path)
    _flag(cmd, "-om", output_modules)
    _flag(cmd, "--json", json_output)
    _flag(cmd, "--allow-deadly", allow_deadly)
    _flag(cmd, "-v", verbose)
    _flag(cmd, "-d", debug)
    _flag(cmd, "-s", silent)
    _flag(cmd, "--force", force)
    _flag(cmd, "-y", yes)
    _flag(cmd, "--dry-run", dry_run)
    _flag(cmd, "--proxy", proxy)
    _repeat_flag(cmd, "-H", custom_headers)
    _repeat_flag(cmd, "-C", custom_cookies)
    _flag(cmd, "--user-agent", user_agent)
    _flag(cmd, "--fast", fast_mode)
    _flag(cmd, "--exclude-cdn", exclude_cdn)
    return _run(cmd, timeout=max(settings.tool_timeout_seconds, 600), output_files=[output_dir_path] if output_dir_path else None)



def run_whatweb(
    targets: list[str],
    aggression: int | None = None,
    plugins: list[str] | None = None,
    user_agent: str | None = None,
    headers: list[str] | None = None,
    basic_auth: str | None = None,
    max_threads: int | None = None,
    open_timeout: int | None = None,
    read_timeout: int | None = None,
    wait: int | None = None,
    proxy: str | None = None,
    no_errors: bool = False,
    verbose: bool = False,
    log_json: str | None = None,
    log_brief: str | None = None,
) -> dict:
    cmd = ["whatweb"]
    _flag(cmd, "-a", aggression)
    _flag(cmd, "-p", plugins)
    _flag(cmd, "-U", user_agent)
    _repeat_flag(cmd, "-H", headers)
    _flag(cmd, "-u", basic_auth)
    _flag(cmd, "-t", max_threads)
    _flag(cmd, "--open-timeout", open_timeout)
    _flag(cmd, "--read-timeout", read_timeout)
    _flag(cmd, "--wait", wait)
    _flag(cmd, "--proxy", proxy)
    _flag(cmd, "--no-errors", no_errors)
    _flag(cmd, "-v", verbose)
    log_json_path = _resolve_output_path(log_json, default_name="whatweb_log.json")
    log_brief_path = _resolve_output_path(log_brief, default_name="whatweb_log.txt")
    _flag(cmd, "--log-json", log_json_path)
    _flag(cmd, "--log-brief", log_brief_path)
    cmd += list(targets)
    output_paths = [p for p in (log_json_path, log_brief_path) if p]
    return _run(cmd, output_files=output_paths)



def run_enum4linux(
    target: str,
    all_simple: bool = False,
    users: bool = False,
    machine_list: bool = False,
    netbios_names: bool = False,
    shares: bool = False,
    password_policy: bool = False,
    groups: bool = False,
    detailed: bool = False,
    rid_cycling: bool = False,
    rid_range: str | None = None,
    known_username: str | None = None,
    workgroup: str | None = None,
    verbose: bool = False,
    username: str | None = None,
    password: str | None = None,
) -> dict:
    cmd = ["enum4linux"]
    _flag(cmd, "-a", all_simple)
    _flag(cmd, "-U", users)
    _flag(cmd, "-M", machine_list)
    _flag(cmd, "-N", netbios_names)
    _flag(cmd, "-S", shares)
    _flag(cmd, "-P", password_policy)
    _flag(cmd, "-G", groups)
    _flag(cmd, "-d", detailed)
    _flag(cmd, "-r", rid_cycling)
    _flag(cmd, "-R", rid_range)
    _flag(cmd, "-k", known_username)
    _flag(cmd, "-w", workgroup)
    _flag(cmd, "-v", verbose)
    _flag(cmd, "-u", username)
    _flag(cmd, "-p", password)
    if not any([all_simple, users, machine_list, netbios_names, shares, password_policy, groups, rid_cycling]):
        cmd.append("-a")
    cmd.append(target)
    return _run(cmd)



def run_wpscan(
    url: str,
    enumerate: list[str] | None = None,
    detection_mode: str | None = None,
    api_token: str | None = None,
    user_agent: str | None = None,
    random_user_agent: bool = False,
    max_threads: int | None = None,
    request_timeout: int | None = None,
    connect_timeout: int | None = None,
    disable_tls_checks: bool = False,
    stealthy: bool = False,
    force: bool = False,
    output_file: str | None = None,
    output_format: str | None = None,
    verbose: bool = False,
) -> dict:
    
    cmd = ["wpscan", "--url", url]
    _flag(cmd, "--enumerate", enumerate)
    _flag(cmd, "--detection-mode", detection_mode)
    _flag(cmd, "--api-token", api_token)
    _flag(cmd, "--user-agent", user_agent)
    _flag(cmd, "--random-user-agent", random_user_agent)
    _flag(cmd, "--max-threads", max_threads)
    _flag(cmd, "--request-timeout", request_timeout)
    _flag(cmd, "--connect-timeout", connect_timeout)
    _flag(cmd, "--disable-tls-checks", disable_tls_checks)
    _flag(cmd, "--stealthy", stealthy)
    _flag(cmd, "--force", force)
    output_path = _resolve_output_path(output_file, default_name="wpscan_output.txt")
    _flag(cmd, "--output", output_path)
    _flag(cmd, "--format", output_format)
    _flag(cmd, "-v", verbose)
    cmd += ["--no-update"]
    return _run(cmd, timeout=max(settings.tool_timeout_seconds, 300), output_files=[output_path] if output_path else None)



def run_waymore(
    input_target: str,
    no_subs: bool = False,
    mode: str | None = None,
    output_urls: str | None = None,
    output_responses: str | None = None,
    filter_responses_only: bool = False,
    from_date: str | None = None,
    to_date: str | None = None,
    capture_interval: str | None = None,
    regex_after: str | None = None,
    limit: int | None = None,
    limit_to_country_codes: str | None = None,
    limit_to_year: str | None = None,
    exclude_wayback: bool = False,
    exclude_commoncrawl: bool = False,
    exclude_otx: bool = False,
    exclude_urlscan: bool = False,
    exclude_virustotal: bool = False,
    keywords_only: bool = False,
    threads: int | None = None,
    processes: int | None = None,
    retries: int | None = None,
    verbose: bool = False,
) -> dict:
    cmd = ["waymore", "-i", input_target]
    _flag(cmd, "-n", no_subs)
    _flag(cmd, "-mode", mode)
    output_urls_path = _resolve_output_path(output_urls, default_name="waymore_urls.txt")
    output_responses_path = _resolve_output_path(output_responses, default_name="waymore_responses")
    _flag(cmd, "-oU", output_urls_path)
    _flag(cmd, "-oR", output_responses_path)
    _flag(cmd, "-f", filter_responses_only)
    _flag(cmd, "-from", from_date)
    _flag(cmd, "-to", to_date)
    _flag(cmd, "-ci", capture_interval)
    _flag(cmd, "-ra", regex_after)
    _flag(cmd, "-l", limit)
    _flag(cmd, "-lcc", limit_to_country_codes)
    _flag(cmd, "-lcy", limit_to_year)
    _flag(cmd, "-xwm", exclude_wayback)
    _flag(cmd, "-xcc", exclude_commoncrawl)
    _flag(cmd, "-xav", exclude_otx)
    _flag(cmd, "-xus", exclude_urlscan)
    _flag(cmd, "-xvt", exclude_virustotal)
    _flag(cmd, "-ko", keywords_only)
    _flag(cmd, "-t", threads)
    _flag(cmd, "-p", processes)
    _flag(cmd, "-r", retries)
    _flag(cmd, "-v", verbose)
    waymore_paths = [p for p in (output_urls_path, output_responses_path) if p]
    return _run(cmd, timeout=max(settings.tool_timeout_seconds, 300), output_files=waymore_paths)



def run_dig(
    name: str,
    record_type: str | None = None,
    server: str | None = None,
    port: int | None = None,
    reverse: bool = False,
    short: bool = True,
    trace: bool = False,
    ipv4_only: bool = False,
    ipv6_only: bool = False,
    tries: int | None = None,
    timeout: int | None = None,
) -> dict:
    cmd = ["dig"]
    if server:
        cmd.append(server if server.startswith("@") else f"@{server}")
    _flag(cmd, "-p", port)
    _flag(cmd, "-4", ipv4_only)
    _flag(cmd, "-6", ipv6_only)
    if reverse:
        cmd.append("-x")
    cmd.append(name)
    if record_type:
        cmd.append(record_type)
    if trace:
        cmd.append("+trace")
    if tries is not None:
        cmd.append(f"+tries={tries}")
    if timeout is not None:
        cmd.append(f"+time={timeout}")
    if short:
        cmd.append("+short")
    return _run(cmd)



def run_kiterunner_scan(
    target: str,
    wordlist: str | None = None,
    api_wordlist: str | None = None,
    headers: list[str] | None = None,
    methods: list[str] | None = None,
    max_connection_per_host: int | None = None,
    max_jobs: int | None = None,
    delay: str | None = None,
    timeout: str | None = None,
    fail_status_codes: str | None = None,
    ignore_length: int | None = None,
    user_agent: str | None = None,
    insecure: bool = False,
    quiet: bool = False,
    output_format: str | None = None,
) -> dict:
    wordlist, _ = _resolve_wordlist(wordlist, strict=False)
    cmd = ["kr", "scan", target]
    _flag(cmd, "-w", wordlist)
    _flag(cmd, "-A", api_wordlist)
    cookie_hdr = _identity_cookie_value(_identity_for_targets([target]))
    if cookie_hdr:
        headers = _merge_header(headers, "Cookie", cookie_hdr)
    _repeat_flag(cmd, "-H", headers)
    _flag(cmd, "-X", methods)
    _flag(cmd, "-x", max_connection_per_host)
    _flag(cmd, "-j", max_jobs)
    _flag(cmd, "--delay", delay)
    _flag(cmd, "--timeout", timeout)
    _flag(cmd, "--fail-status-codes", fail_status_codes)
    _flag(cmd, "--ignore-length", ignore_length)
    _flag(cmd, "--user-agent", user_agent)
    _flag(cmd, "-k", insecure)
    _flag(cmd, "-q", quiet)
    _flag(cmd, "-o", output_format)
    return _run(cmd, timeout=max(settings.tool_timeout_seconds, 300))



def run_amass_enum(
    domain: str,
    passive: bool = False,
    active: bool = False,
    brute: bool = False,
    wordlist: str | None = None,
    min_for_recursive: int | None = None,
    norecursive: bool = False,
    noalts: bool = False,
    ports: str | None = None,
    resolvers: str | None = None,
    resolvers_file: str | None = None,
    exclude_sources: str | None = None,
    include_sources: str | None = None,
    show_sources: bool = False,
    show_ip: bool = False,
    timeout_minutes: int | None = None,
    output_file: str | None = None,
    json_output: str | None = None,
) -> dict:
    
    if wordlist or brute:
        wordlist, wl_err = _resolve_wordlist(wordlist, default_alias="subdomains" if brute else None)
        if wl_err:
            return wl_err
    resolvers_file, _ = _resolve_wordlist(resolvers_file, strict=False)
    cmd = ["amass", "enum", "-d", domain]
    _flag(cmd, "-passive", passive)
    _flag(cmd, "-active", active)
    _flag(cmd, "-brute", brute)
    _flag(cmd, "-w", wordlist)
    _flag(cmd, "-min-for-recursive", min_for_recursive)
    _flag(cmd, "-norecursive", norecursive)
    _flag(cmd, "-noalts", noalts)
    _flag(cmd, "-p", ports)
    _flag(cmd, "-r", resolvers)
    _flag(cmd, "-rf", resolvers_file)
    _flag(cmd, "-exclude", exclude_sources)
    _flag(cmd, "-include", include_sources)
    _flag(cmd, "-src", show_sources)
    _flag(cmd, "-ip", show_ip)
    _flag(cmd, "-timeout", timeout_minutes)
    amass_output_path = _resolve_output_path(output_file, default_name="amass_output.txt")
    amass_json_path = _resolve_output_path(json_output, default_name="amass_output.json")
    _flag(cmd, "-o", amass_output_path)
    _flag(cmd, "-json", amass_json_path)
    amass_paths = [p for p in (amass_output_path, amass_json_path) if p]
    return _run(cmd, timeout=max(settings.tool_timeout_seconds, 300), output_files=amass_paths)



def run_assetfinder(domain: str, subs_only: bool = True) -> dict:
    cmd = ["assetfinder"]
    _flag(cmd, "--subs-only", subs_only)
    cmd.append(domain)
    return _run(cmd)



def run_gau(
    domains: list[str],
    subs: bool = False,
    providers: list[str] | None = None,
    blacklist: list[str] | None = None,
    from_date: str | None = None,
    to_date: str | None = None,
    match_status_codes: list[str] | None = None,
    filter_status_codes: list[str] | None = None,
    match_mime_types: list[str] | None = None,
    filter_mime_types: list[str] | None = None,
    filter_params: bool = False,
    threads: int | None = None,
    retries: int | None = None,
    timeout: int | None = None,
    json_output: bool = True,
    verbose: bool = False,
) -> dict:
    cmd = ["gau"]
    _flag(cmd, "--subs", subs)
    _flag(cmd, "--providers", providers)
    _flag(cmd, "--blacklist", blacklist)
    _flag(cmd, "--from", from_date)
    _flag(cmd, "--to", to_date)
    _flag(cmd, "--mc", match_status_codes)
    _flag(cmd, "--fc", filter_status_codes)
    _flag(cmd, "--mt", match_mime_types)
    _flag(cmd, "--ft", filter_mime_types)
    _flag(cmd, "--fp", filter_params)
    _flag(cmd, "--threads", threads)
    _flag(cmd, "--retries", retries)
    _flag(cmd, "--timeout", timeout)
    _flag(cmd, "--json", json_output)
    _flag(cmd, "--verbose", verbose)
    cmd += list(domains)
    return _run(cmd)



def run_theharvester(
    domain: str,
    sources: list[str] | None = None,     # -b (es. ["crtsh","hackertarget"] o ["all"])
    limit: int | None = None,
    start: int | None = None,
    dns_resolve: bool = False,
    dns_lookup: bool = False,
    dns_brute: bool = False,
    dns_server: str | None = None,
    filename: str | None = None,
    shodan: bool = False,
    proxies: bool = False,
    virtual_host: bool = False,
    google_dork: bool = False,
    screenshot_dir: str | None = None,
) -> dict:
    cmd = ["theHarvester", "-d", domain]
    _flag(cmd, "-b", sources or ["crtsh"])
    _flag(cmd, "-l", limit)
    _flag(cmd, "-S", start)
    _flag(cmd, "-n", dns_resolve)
    _flag(cmd, "--dns-lookup", dns_lookup)
    _flag(cmd, "-c", dns_brute)
    _flag(cmd, "-e", dns_server)
    theharvester_filename_path = _resolve_output_path(filename, default_name="theharvester_report.html")
    screenshot_dir_path = _resolve_output_path(screenshot_dir, default_name="theharvester_screenshots")
    _flag(cmd, "-f", theharvester_filename_path)
    _flag(cmd, "-s", shodan)
    _flag(cmd, "-p", proxies)
    _flag(cmd, "-v", virtual_host)
    _flag(cmd, "-g", google_dork)
    _flag(cmd, "--screenshot", screenshot_dir_path)
    th_paths = [p for p in (theharvester_filename_path, screenshot_dir_path) if p]
    return _run(cmd, timeout=max(settings.tool_timeout_seconds, 300), output_files=th_paths)



def run_dnsx(
    domain: str | None = None,
    list_file: str | None = None,
    record_types: list[str] | None = None,
    resolvers: list[str] | None = None,
    wildcard_threshold: int | None = None,
    wildcard_domain: str | None = None,
    threads: int | None = None,
    rate_limit: int | None = None,
    retries: int | None = None,
    resp: bool = False,
    resp_only: bool = False,
    a: bool = False,
    aaaa: bool = False,
    cname: bool = False,
    mx: bool = False,
    ns: bool = False,
    txt: bool = False,
    srv: bool = False,
    ptr: bool = False,
    soa: bool = False,
    axfr: bool = False,
    caa: bool = False,
) -> dict:
    cmd = ["dnsx"]
    _flag(cmd, "-d", domain)
    _flag(cmd, "-l", list_file)
    _flag(cmd, "-r", resolvers)
    _flag(cmd, "-wt", wildcard_threshold)
    _flag(cmd, "-wd", wildcard_domain)
    _flag(cmd, "-t", threads)
    _flag(cmd, "-rl", rate_limit)
    _flag(cmd, "-retry", retries)
    _flag(cmd, "-resp", resp)
    _flag(cmd, "-resp-only", resp_only)
    _flag(cmd, "-a", a)
    _flag(cmd, "-aaaa", aaaa)
    _flag(cmd, "-cname", cname)
    _flag(cmd, "-mx", mx)
    _flag(cmd, "-ns", ns)
    _flag(cmd, "-txt", txt)
    _flag(cmd, "-srv", srv)
    _flag(cmd, "-ptr", ptr)
    _flag(cmd, "-soa", soa)
    _flag(cmd, "-axfr", axfr)
    _flag(cmd, "-caa", caa)
    if record_types:
        for rt in record_types:
            cmd.append(f"-{rt.lower()}")
    cmd += ["-silent", "-json"]
    return _run(cmd)


# MASSDNS — resolver DNS massivo ad alte performance

def run_massdns(
    list_file: str,
    resolvers_file: str,
    record_type: str = "A",
    output_file: str | None = None,
    output_path: str | None = None,
    socket_count: int | None = None,
    hashmap_size: int | None = None,
    resolve_count: int | None = None,
    interval_ms: int | None = None,
    quiet: bool = True,
    retry: str | None = None,
    status_format: bool = False,
) -> dict:
    
    resolvers_file, _ = _resolve_wordlist(resolvers_file, strict=False)
    cmd = ["massdns"]
    _flag(cmd, "-t", record_type)
    _flag(cmd, "-r", resolvers_file)
    _flag(cmd, "-o", output_file or "J")
    _flag(cmd, "-w", output_path)
    _flag(cmd, "--socket-count", socket_count)
    _flag(cmd, "-s", hashmap_size)
    _flag(cmd, "-c", resolve_count)
    _flag(cmd, "-i", interval_ms)
    _flag(cmd, "-q", quiet)
    _flag(cmd, "--retry", retry)
    cmd.append(list_file)
    return _run(cmd, timeout=max(settings.tool_timeout_seconds, 300))



def run_puredns(
    mode: str,
    target: str,
    wordlist: str | None = None,
    resolvers: str | None = None,
    resolvers_trusted: str | None = None,
    wildcard_tests: int | None = None,
    wildcard_batch: int | None = None,
    skip_wildcard_filter: bool = False,
    skip_validation: bool = False,
    rate_limit: int | None = None,
    rate_limit_trusted: int | None = None,
    num_workers: int | None = None,
    write_file: str | None = None,
    write_wildcards_file: str | None = None,
    write_massdns_file: str | None = None,
    quiet: bool = True,
) -> dict:
    
    if mode not in ("resolve", "bruteforce"):
        return {"ok": False, "error": "mode deve essere 'resolve' o 'bruteforce'."}
    if mode == "bruteforce" and not wordlist:
        return {
            "ok": False,
            "error": (
                "mode='bruteforce' richiede una 'wordlist' esplicita (path o alias SecLists: "
                + ", ".join(k for k in SECLISTS_WORDLISTS if k.startswith("subdomains"))
                + ")."
            ),
        }
    if mode == "bruteforce":
        wordlist, wl_err = _resolve_wordlist(wordlist)
        if wl_err:
            return wl_err
    resolvers, _ = _resolve_wordlist(resolvers, strict=False)
    resolvers_trusted, _ = _resolve_wordlist(resolvers_trusted, strict=False)
    cmd = ["puredns", mode, target]
    if mode == "bruteforce":
        cmd.append(wordlist)
    _flag(cmd, "-r", resolvers)
    _flag(cmd, "--resolvers-trusted", resolvers_trusted)
    _flag(cmd, "--wildcard-tests", wildcard_tests)
    _flag(cmd, "--wildcard-batch", wildcard_batch)
    _flag(cmd, "--skip-wildcard-filter", skip_wildcard_filter)
    _flag(cmd, "--skip-validation", skip_validation)
    _flag(cmd, "-l", rate_limit)
    _flag(cmd, "--rate-limit-trusted", rate_limit_trusted)
    _flag(cmd, "-w", write_file)
    _flag(cmd, "--write-wildcards", write_wildcards_file)
    _flag(cmd, "--write-massdns", write_massdns_file)
    _flag(cmd, "-q", quiet)
    return _run(cmd, timeout=max(settings.tool_timeout_seconds, 600))



def run_dnsrecon(
    domain: str,
    name_server: str | None = None,
    record_type: str | None = None,
    wordlist: str | None = None,
    threads: int | None = None,
    enumerate_axfr: bool = False,
    tcp: bool = False,
    output_file: str | None = None,
    output_format: str | None = None,
    iw: bool = False,
    disable_check_bindversion: bool = False,
) -> dict:
    if wordlist or record_type == "brt":
        wordlist, wl_err = _resolve_wordlist(wordlist, default_alias="subdomains" if record_type == "brt" else None)
        if wl_err:
            return wl_err
    cmd = ["dnsrecon", "-d", domain]
    _flag(cmd, "-n", name_server)
    _flag(cmd, "-t", record_type)
    _flag(cmd, "-D", wordlist)
    _flag(cmd, "--threads", threads)
    _flag(cmd, "--iw", iw)
    _flag(cmd, "-b", disable_check_bindversion)
    dnsrecon_output_path = _resolve_output_path(output_file, default_name="dnsrecon_output") if output_format else None
    if output_format == "xml":
        _flag(cmd, "-x", dnsrecon_output_path)
    elif output_format == "json":
        _flag(cmd, "-j", dnsrecon_output_path)
    elif output_format == "csv":
        _flag(cmd, "-c", dnsrecon_output_path)
    return _run(cmd, timeout=max(settings.tool_timeout_seconds, 300), output_files=[dnsrecon_output_path] if dnsrecon_output_path else None)



def run_asnmap(
    asn: str | None = None,
    domain: str | None = None,
    ip: str | None = None,
    org: str | None = None,
    list_file: str | None = None,
    output_file: str | None = None,
) -> dict:
    if not any([asn, domain, ip, org, list_file]):
        return {"ok": False, "error": "Specifica almeno uno tra asn, domain, ip, org o list_file."}
    cmd = ["asnmap"]
    _flag(cmd, "-a", asn)
    _flag(cmd, "-d", domain)
    _flag(cmd, "-i", ip)
    _flag(cmd, "-org", org)
    _flag(cmd, "-f", list_file)
    asnmap_output_path = _resolve_output_path(output_file, default_name="asnmap_output.txt")
    _flag(cmd, "-o", asnmap_output_path)
    cmd.append("-silent")
    return _run(cmd, output_files=[asnmap_output_path] if asnmap_output_path else None)



def run_uncover(
    query: str | list[str] | None = None,
    query_file: str | None = None,
    engines: list[str] | None = None,
    fields: str | None = None,
    limit: int | None = None,
    output_file: str | None = None,
    json_output: bool = True,
    rate_limit: int | None = None,
    timeout: int | None = None,
    retry: int | None = None,
) -> dict:
    
    if not query and not query_file:
        return {"ok": False, "error": "Specifica 'query' o 'query_file'."}
    cmd = ["uncover"]
    _flag(cmd, "-q", query if query else query_file)
    _flag(cmd, "-e", engines)
    _flag(cmd, "-f", fields)
    _flag(cmd, "-l", limit)
    uncover_output_path = _resolve_output_path(output_file, default_name="uncover_output.txt")
    _flag(cmd, "-o", uncover_output_path)
    _flag(cmd, "-json", json_output)
    _flag(cmd, "-rl", rate_limit)
    _flag(cmd, "-timeout", timeout)
    _flag(cmd, "-retry", retry)
    cmd.append("-silent")
    return _run(cmd, output_files=[uncover_output_path] if uncover_output_path else None)



def run_gowitness(
    list_file: str | None = None,
    url: str | None = None,
    threads: int | None = None,
    timeout: int | None = None,
    delay: int | None = None,
    resolution_x: int | None = None,
    resolution_y: int | None = None,
    user_agent: str | None = None,
    screenshot_path: str | None = None,
    write_db: bool = False,
    disable_tls_validation: bool = False,
) -> dict:
    if not url and not list_file:
        return {"ok": False, "error": "Specifica 'url' o 'list_file'."}
    cmd = ["gowitness", "scan"]
    if list_file:
        cmd += ["file", "-f", list_file]
    else:
        cmd += ["single", "-u", url]
    _flag(cmd, "--threads", threads)
    _flag(cmd, "--timeout", timeout)
    _flag(cmd, "--delay", delay)
    _flag(cmd, "--resolution-x", resolution_x)
    _flag(cmd, "--resolution-y", resolution_y)
    _flag(cmd, "--user-agent", user_agent)
    screenshot_dir_path = _resolve_output_path(screenshot_path, default_name="gowitness_screenshots")
    _flag(cmd, "--screenshot-path", screenshot_dir_path)
    _flag(cmd, "--write-db", write_db)
    _flag(cmd, "--disable-tls-validation", disable_tls_validation)
    return _run(cmd, timeout=max(settings.tool_timeout_seconds, 300), output_files=[screenshot_dir_path] if screenshot_dir_path else None)



def run_testssl(
    target: str,
    fast: bool = False,
    protocols: bool = False,
    vulnerabilities: bool = False,
    headers: bool = False,         # -h (HTTP security headers)
    ciphers: bool = False,
    full_cert_info: bool = False,
    output_file: str | None = None,
    output_format: str | None = None,
    warnings_off: bool = False,    # --warnings off
    quiet: bool = True,
    color: bool = False,
) -> dict:
    cmd = ["testssl.sh"]
    _flag(cmd, "--fast", fast)
    _flag(cmd, "-p", protocols)
    _flag(cmd, "-U", vulnerabilities)
    _flag(cmd, "-h", headers)
    _flag(cmd, "-e", ciphers)
    _flag(cmd, "--full", full_cert_info)
    testssl_output_path = _resolve_output_path(output_file, default_name="testssl_output") if output_format else None
    if output_format == "json":
        _flag(cmd, "--jsonfile", testssl_output_path)
    elif output_format == "csv":
        _flag(cmd, "--csvfile", testssl_output_path)
    elif output_format == "html":
        _flag(cmd, "--htmlfile", testssl_output_path)
    if warnings_off:
        cmd += ["--warnings", "off"]
    _flag(cmd, "--quiet", quiet)
    if not color:
        cmd.append("--color=0")
    cmd.append(target)
    return _run(cmd, timeout=max(settings.tool_timeout_seconds, 300), output_files=[testssl_output_path] if testssl_output_path else None)



def run_wafw00f(
    url: str,
    find_all: bool = False,
    proxy: str | None = None,
    headers_file: str | None = None,
    output_file: str | None = None,
    output_format: str | None = None,
    verbose: bool = False,
) -> dict:
    
    cmd = ["wafw00f"]
    _flag(cmd, "-a", find_all)
    _flag(cmd, "-p", proxy)
    _flag(cmd, "-H", headers_file)
    wafw00f_output_path = _resolve_output_path(output_file, default_name="wafw00f_output.txt")
    _flag(cmd, "-o", wafw00f_output_path)
    _flag(cmd, "-f", output_format)
    _flag(cmd, "-v", verbose)
    cmd.append(url)
    return _run(cmd, output_files=[wafw00f_output_path] if wafw00f_output_path else None)



def run_arjun(
    url: str | None = None,
    list_file: str | None = None,
    method: str | None = None,
    wordlist: str | None = None,
    threads: int | None = None,
    delay: float | None = None,
    stable: bool = False,
    rate_limit: int | None = None,
    headers: list[str] | None = None,
    include_str: str | None = None,
    chunk_size: int | None = None,
    timeout: int | None = None,
    output_file: str | None = None,
    passive: bool = False,
) -> dict:
    
    if not url and not list_file:
        return {"ok": False, "error": "Specifica 'url' o 'list_file'."}
    if wordlist:
        wordlist, wl_err = _resolve_wordlist(wordlist)
        if wl_err:
            return wl_err
    cmd = ["arjun"]
    _flag(cmd, "-u", url)
    _flag(cmd, "-i", list_file)
    _flag(cmd, "-m", method)
    _flag(cmd, "-w", wordlist)
    _flag(cmd, "-t", threads)
    _flag(cmd, "-d", delay)
    _flag(cmd, "--stable", stable)
    _flag(cmd, "--rate-limit", rate_limit)
    _arjun_headers = list(headers or [])
    _arjun_headers = _merge_header(_arjun_headers, "User-Agent", settings.default_user_agent)
    if url:
        cookie_hdr = _identity_cookie_value(_identity_for_targets([url]))
        if cookie_hdr:
            _arjun_headers = _merge_header(_arjun_headers, "Cookie", cookie_hdr)
    if _arjun_headers:
        _flag(cmd, "--headers", "\n".join(_arjun_headers))
    _flag(cmd, "--include", include_str)
    _flag(cmd, "-c", chunk_size)
    _flag(cmd, "-T", timeout)
    arjun_output_path = _resolve_output_path(output_file, default_name="arjun_output.json")
    _flag(cmd, "-o", arjun_output_path)
    _flag(cmd, "--passive", passive)
    return _run(cmd, timeout=max(settings.tool_timeout_seconds, 300), output_files=[arjun_output_path] if arjun_output_path else None)



def run_subjs(
    list_file: str | None = None,
    concurrency: int | None = None,
    timeout: int | None = None,
    user_agent: str | None = None,
    input_data: list[str] | None = None,
) -> dict:
    
    cmd = ["subjs"]
    _flag(cmd, "-c", concurrency)
    _flag(cmd, "-t", timeout)
    _flag(cmd, "-ua", user_agent)
    _flag(cmd, "-i", list_file)
    stdin_data = "\n".join(input_data) if input_data else None
    binary = "subjs"
    if shutil.which(binary) is None:
        return {"ok": False, "error": f"Binario '{binary}' non trovato nel PATH.", "cmd": " ".join(cmd)}
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE if stdin_data is not None else None,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        return _communicate(proc, settings.tool_timeout_seconds, stdin_data=stdin_data)
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": str(e), "cmd": " ".join(cmd)}



def run_linkfinder(
    input_target: str,
    output_file: str | None = None,
    regex: str | None = None,
    domain_scope: str | None = None,
    cookies: str | None = None,
    burp_mode: bool = False,
) -> dict:
    
    cmd = ["linkfinder", "-i", input_target]
    linkfinder_output_path = _resolve_output_path(output_file, default_name="linkfinder_output.html") if output_file else None
    _flag(cmd, "-o", linkfinder_output_path or "cli")
    _flag(cmd, "-r", regex)
    _flag(cmd, "-d", domain_scope)
    if cookies is None and input_target.startswith(("http://", "https://")):
        cookies = _identity_cookie_value(_identity_for_targets([input_target]))
    _flag(cmd, "-c", cookies)
    _flag(cmd, "-b", burp_mode)
    return _run(cmd, output_files=[linkfinder_output_path] if linkfinder_output_path else None)



def run_github_subdomains(
    domain: str,
    tokens_file: str | None = None,
    token: str | None = None,
    output_file: str | None = None,
    raw: bool = False,
    extended: bool = False,
    quick: bool = False,
) -> dict:
    
    cmd = ["github-subdomains", "-d", domain]
    _flag(cmd, "-t", tokens_file)
    gh_output_path = _resolve_output_path(output_file, default_name="github_subdomains.txt")
    _flag(cmd, "-o", gh_output_path)
    _flag(cmd, "-raw", raw)
    _flag(cmd, "-e", extended)
    _flag(cmd, "-q", quick)
    if token and not tokens_file:
        import os
        env = dict(**{"GITHUB_TOKEN": token})
        return _run_with_env(cmd, env, output_files=[gh_output_path] if gh_output_path else None)
    return _run(cmd, timeout=max(settings.tool_timeout_seconds, 300), output_files=[gh_output_path] if gh_output_path else None)



def run_cloud_enum(
    keyword: str | list[str] | None = None,
    keyword_file: str | None = None,
    mutations_file: str | None = None,
    platforms: list[str] | None = None,
    resolvers_file: str | None = None,
    threads: int | None = None,
    output_file: str | None = None,
    quickscan: bool = False,
    disable_aws: bool = False,
    disable_azure: bool = False,
    disable_gcp: bool = False,
) -> dict:
    
    if not keyword and not keyword_file:
        return {"ok": False, "error": "Specifica 'keyword' o 'keyword_file'."}
    mutations_file, _ = _resolve_wordlist(mutations_file, strict=False)
    resolvers_file, _ = _resolve_wordlist(resolvers_file, strict=False)
    cmd = ["cloud_enum"]
    _flag(cmd, "-k", keyword)
    _flag(cmd, "-kf", keyword_file)
    _flag(cmd, "-m", mutations_file)
    _flag(cmd, "-p", platforms)
    _flag(cmd, "--resolvers", resolvers_file)
    _flag(cmd, "-t", threads)
    cloud_enum_output_path = _resolve_output_path(output_file, default_name="cloud_enum_output.txt")
    _flag(cmd, "-l", cloud_enum_output_path)
    _flag(cmd, "-qs", quickscan)
    _flag(cmd, "--disable-aws", disable_aws)
    _flag(cmd, "--disable-azure", disable_azure)
    _flag(cmd, "--disable-gcp", disable_gcp)
    return _run(cmd, timeout=max(settings.tool_timeout_seconds, 600), output_files=[cloud_enum_output_path] if cloud_enum_output_path else None)



def run_fav_up(
    url: str | None = None,
    favicon_file: str | None = None,
    shodan_api_key: str | None = None,
    silent: bool = False,
) -> dict:
    if not url and not favicon_file:
        return {"ok": False, "error": "Specifica 'url' o 'favicon_file'."}
    cmd = ["favUp"]
    _flag(cmd, "-w", url)
    _flag(cmd, "-f", favicon_file)
    _flag(cmd, "-S", shodan_api_key)
    _flag(cmd, "-s", silent)
    return _run(cmd)



def run_subjack(
    list_file: str,
    threads: int | None = None,
    timeout: int | None = None,
    fingerprints_file: str | None = None,
    output_file: str | None = None,
    ssl_check: bool = False,
    all_findings: bool = False,
    verbose: bool = False,
) -> dict:
    
    cmd = ["subjack", "-w", list_file]
    _flag(cmd, "-t", threads)
    _flag(cmd, "-timeout", timeout)
    _flag(cmd, "-c", fingerprints_file)
    subjack_output_path = _resolve_output_path(output_file, default_name="subjack_output.txt")
    _flag(cmd, "-o", subjack_output_path)
    _flag(cmd, "-ssl", ssl_check)
    _flag(cmd, "-a", all_findings)
    _flag(cmd, "-v", verbose)
    return _run(cmd, timeout=max(settings.tool_timeout_seconds, 300), output_files=[subjack_output_path] if subjack_output_path else None)



def run_graphw00f(
    url: str,
    detect_only: bool = False,
    find_mode: bool = False,
    headers: list[str] | None = None,
    proxy: str | None = None,
    user_agent: str | None = None,
    timeout: int | None = None,
    output_file: str | None = None,
) -> dict:
    
    cmd = ["graphw00f", "-t", url]
    _flag(cmd, "-d", detect_only)
    _flag(cmd, "-f", find_mode)
    _repeat_flag(cmd, "-H", headers)
    _flag(cmd, "-p", proxy)
    _flag(cmd, "-u", user_agent or settings.default_user_agent)
    _flag(cmd, "-T", timeout)
    graphw00f_output_path = _resolve_output_path(output_file, default_name="graphw00f_output.csv")
    _flag(cmd, "-o", graphw00f_output_path)
    return _run(cmd, output_files=[graphw00f_output_path] if graphw00f_output_path else None)



def run_nuclei(
    target: str | list[str] | None = None,
    list_file: str | None = None,
    templates: list[str] | None = None,
    template_url: list[str] | None = None,
    exclude_templates: list[str] | None = None,
    tags: list[str] | None = None,
    exclude_tags: list[str] | None = None,
    severity: list[str] | None = None,
    exclude_severity: list[str] | None = None,
    author: list[str] | None = None,
    exclude_matchers: list[str] | None = None,
    rate_limit: int | None = None,
    bulk_size: int | None = None,
    concurrency: int | None = None,
    timeout: int | None = None,
    retries: int | None = None,
    headers: list[str] | None = None,
    proxy: str | None = None,
    follow_redirects: bool = False,
    passive: bool = False,
    new_templates: bool = False,
    no_interactsh: bool = False,
    update_templates: bool = False,
    output_file: str | None = None,
) -> dict:
    
    if not target and not list_file:
        return {"ok": False, "error": "Specifica 'target' o 'list_file'."}
    if templates:
        resolved, missing = resolve_nuclei_template_paths(templates)
        if missing:
            root = _nuclei_templates_root()
            root_hint = (
                f"clone trovato in '{root}', ma il file non esiste a questo path"
                if root is not None
                else (
                    "nessun clone di nuclei-templates trovato (imposta "
                    "NUCLEI_TEMPLATES_DIR o clona in ~/nuclei-templates: "
                    "git clone https://github.com/projectdiscovery/nuclei-templates)"
                )
            )
            return {
                "ok": False,
                "error": (
                    f"Template nuclei non risolvibili: {', '.join(missing)} ({root_hint}). "
                    "Verifica che la repo sia clonata/aggiornata e che il path in "
                    "techniques.yaml sia ancora corretto: la repo upstream riorganizza "
                    "le cartelle di tanto in tanto."
                ),
            }
        templates = resolved
    cmd = ["nuclei"]
    if isinstance(target, (list, tuple)):
        _repeat_flag(cmd, "-u", target)
    else:
        _flag(cmd, "-u", target)
    _flag(cmd, "-l", list_file)
    _flag(cmd, "-t", templates)
    _flag(cmd, "-turl", template_url)
    _flag(cmd, "-etemplate", exclude_templates)
    _flag(cmd, "-tags", tags)
    _flag(cmd, "-etags", exclude_tags)
    _flag(cmd, "-severity", severity)
    _flag(cmd, "-exclude-severity", exclude_severity)
    _flag(cmd, "-author", author)
    _flag(cmd, "-em", exclude_matchers)
    _flag(cmd, "-rl", rate_limit)
    _flag(cmd, "-bs", bulk_size)
    _flag(cmd, "-c", concurrency)
    _flag(cmd, "-timeout", timeout)
    _flag(cmd, "-retries", retries)
    _nuclei_targets = (
        [t for t in target if isinstance(t, str)] if isinstance(target, (list, tuple)) else ([target] if target else [])
    )
    headers = _merge_header(headers, "User-Agent", settings.default_user_agent)
    if _nuclei_targets:
        cookie_hdr = _identity_cookie_value(_identity_for_targets(_nuclei_targets))
        if cookie_hdr:
            headers = _merge_header(headers, "Cookie", cookie_hdr)
    _repeat_flag(cmd, "-H", headers)
    _flag(cmd, "-proxy", proxy)
    _flag(cmd, "-fr", follow_redirects)
    _flag(cmd, "-passive", passive)
    _flag(cmd, "-nt", new_templates)
    _flag(cmd, "-ni", no_interactsh)
    _flag(cmd, "-ut", update_templates)
    nuclei_output_path = _resolve_output_path(output_file, default_name="nuclei_output.jsonl")
    _flag(cmd, "-o", nuclei_output_path)
    cmd += ["-silent", "-jsonl"]
    return _run(cmd, timeout=max(settings.tool_timeout_seconds, 600), output_files=[nuclei_output_path] if nuclei_output_path else None)


NUCLEI_TEMPLATES_DIR = os.getenv("NUCLEI_TEMPLATES_DIR")
_NUCLEI_TEMPLATES_DIR_FALLBACKS = (
    "~/nuclei-templates",
    "~/.local/nuclei-templates",
    "~/.config/nuclei/nuclei-templates",
)


def _nuclei_templates_root() -> str | None:
    candidates = ([NUCLEI_TEMPLATES_DIR] if NUCLEI_TEMPLATES_DIR else []) + list(
        _NUCLEI_TEMPLATES_DIR_FALLBACKS
    )
    for c in candidates:
        if not c:
            continue
        p = os.path.expanduser(c)
        if os.path.isdir(p):
            return p
    return None


def resolve_nuclei_template_paths(templates: list[str]) -> tuple[list[str], list[str]]:
    root = _nuclei_templates_root()
    resolved: list[str] = []
    missing: list[str] = []
    for t in templates:
        is_single_file_ref = (
            not os.path.isabs(t)
            and not t.startswith(("http://", "https://"))
            and t.endswith((".yaml", ".yml"))
        )
        if not is_single_file_ref:
            resolved.append(t)
            continue
        if root is None:
            missing.append(t)
            continue
        candidate = os.path.join(root, t)
        if os.path.isfile(candidate):
            resolved.append(candidate)
        else:
            missing.append(t)
    return resolved, missing


def _run_with_env(cmd: list[str], extra_env: dict, output_files: list[str] | None = None) -> dict:
    binary = cmd[0]
    if shutil.which(binary) is None:
        return {
            "ok": False,
            "error": f"Binario '{binary}' non trovato nel PATH. Installalo per abilitare questo tool.",
            "cmd": " ".join(cmd),
        }
    env = {**os.environ, **extra_env}
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
            start_new_session=True,
        )
        result = _communicate(proc, settings.tool_timeout_seconds)
        if output_files:
            read_back = {}
            for p in output_files:
                entry = _read_output_file(p)
                if entry is not None:
                    read_back[p] = entry
            if read_back:
                result["output_files"] = read_back
        return result
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": str(e), "cmd": " ".join(cmd)}


# ---------------------------------------------------------------------------
# Dichiarazione MCP (Python-only)
# ---------------------------------------------------------------------------


def _decl(
    name: str,
    description: str,
    category: str,
    function: str,
    properties: dict,
    required: tuple[str, ...] = (),
) -> dict:
    """Costruisce una dichiarazione MCP compatta per un handler Python."""
    return {
        "name": name,
        "description": description,
        "category": category,
        "handler": {"type": "python", "module": "mcp.default", "function": function},
        "input_schema": {
            "type": "object",
            "properties": properties,
            "required": list(required),
        },
    }


TOOLS = [
    {
        "name": 'run_subdomain_enum',
        "description": 'Subdomain enumeration passiva (subfinder) su un dominio. Richiede approvazione utente.',
        "category": 'recon',
        "handler": {"type": "python", "module": "mcp.default", "function": 'run_subdomain_enum'},
        "input_schema": {'type': 'object', 'properties': {'domain': {'type': 'string'}}, 'required': ['domain']},
    },
    {
        "name": 'run_httpx_probe',
        "description": 'Verifica quali host/URL sono raggiungibili e rileva tecnologie/status/titolo (httpx). Richiede approvazione utente.',
        "category": 'recon',
        "handler": {"type": "python", "module": "mcp.default", "function": 'run_httpx_probe'},
        "input_schema": {'type': 'object', 'properties': {'targets': {'type': 'array', 'items': {'type': 'string'}}}, 'required': ['targets']},
    },
    {
        "name": 'run_port_scan',
        "description": 'Port scan mirato con service detection (nmap). Di default sulle top 1000 porte, non a tappeto. Richiede approvazione utente.',
        "category": 'recon',
        "handler": {"type": "python", "module": "mcp.default", "function": 'run_port_scan'},
        "input_schema": {'type': 'object', 'properties': {'target': {'type': 'string'}, 'ports': {'type': 'string', 'description': "'top1000' oppure una lista/range es. '80,443,8080-8090'", 'default': 'top1000'}}, 'required': ['target']},
    },
    {
        "name": 'run_secret_scan',
        "description": 'Scan di secret/info-disclosure (trufflehog) su un path locale o un repo git. Richiede approvazione utente.',
        "category": 'recon',
        "handler": {"type": "python", "module": "mcp.default", "function": 'run_secret_scan'},
        "input_schema": {'type': 'object', 'properties': {'path_or_git_url': {'type': 'string'}}, 'required': ['path_or_git_url']},
    },
    {
        "name": 'run_browser_interaction',
        "description": "Apre un browser headless sandboxato su un URL in scope ed esegue una sequenza DICHIARATA di azioni (navigate/click/fill/wait_for_selector/submit) - nessuna azione libera o JS arbitrario: ogni passo è uno di questi cinque tipi, con selettori che devi aver già osservato in un CapabilityNode o in un dump/chunk analizzato in questa conversazione, mai inventati. Usalo quando la verifica richiede un browser REALE (XSS che deve eseguire in un contesto DOM vero, un form che invia via JS invece di un submit HTML semplice, un redirect lato client, un postMessage) - per una singola richiesta HTTP pura usa send_crafted_request, molto più leggero. Cattura e ritorna gli eventi osservati durante l'esecuzione (console error/warning, errori di pagina, dialog intercettati e scartati, richieste di rete scatenate, mutazioni DOM) più i path degli screenshot presi (iniziale, dopo ogni azione, e periodici). Ogni navigazione (inclusi redirect e click che cambiano pagina) viene riverificata contro lo scope: se esce dallo scope l'esecuzione si interrompe subito. Richiede approvazione utente, che vede l'URL e l'intera sequenza di azioni prima dell'esecuzione.",
        "category": 'offensive',
        "handler": {"type": "python", "module": "mcp.default", "function": 'run_browser_interaction'},
        "input_schema": {'type': 'object', 'properties': {'url': {'type': 'string', 'description': 'URL iniziale da cui parte la sessione browser.'}, 'actions': {'type': 'array', 'description': 'Sequenza ordinata di azioni, eseguite una alla volta. Lista vuota = solo navigazione+osservazione della pagina iniziale, nessuna interazione.', 'items': {'type': 'object', 'properties': {'action': {'type': 'string', 'enum': ['navigate', 'click', 'fill', 'wait_for_selector', 'submit']}, 'selector': {'type': 'string', 'description': 'Richiesto per click/fill/wait_for_selector/submit. Deve essere un selettore già osservato realmente (CapabilityNode.params, o un frammento HTML/JS ispezionato in questa conversazione), mai indovinato.'}, 'value': {'type': 'string', 'description': "Richiesto per 'fill': il valore da inserire nel campo."}, 'url': {'type': 'string', 'description': "Richiesto per 'navigate': l'URL di destinazione."}, 'timeout_seconds': {'type': 'number', 'description': 'Default 10, max 10.0.'}}, 'required': ['action']}}}, 'required': ['url']},
    },
    {
        "name": 'run_naabu',
        "description": 'Port scan veloce SYN/CONNECT con naabu (projectdiscovery). Richiede approvazione utente.',
        "category": 'recon',
        "handler": {"type": "python", "module": "mcp.default", "function": 'run_naabu'},
        "input_schema": {'type': 'object', 'properties': {'host': {'type': 'string', 'description': 'host/dominio/CIDR (comma-separated se più di uno)'}, 'list_file': {'type': 'string', 'description': 'file con lista di host'}, 'exclude_hosts': {'type': 'string'}, 'exclude_file': {'type': 'string'}, 'port': {'type': 'string', 'description': "es. '80,443,100-200'"}, 'top_ports': {'type': 'string', 'enum': ['100', '1000', 'full']}, 'exclude_ports': {'type': 'string'}, 'ports_file': {'type': 'string'}, 'port_threshold': {'type': 'integer'}, 'exclude_cdn': {'type': 'boolean', 'description': 'scansiona solo 80/443 per CDN/WAF note'}, 'display_cdn': {'type': 'boolean'}, 'rate': {'type': 'integer', 'description': 'pacchetti al secondo'}, 'c': {'type': 'integer', 'description': 'worker thread interni'}, 'scan_type': {'type': 'string', 'enum': ['s', 'c'], 'description': 's=SYN, c=CONNECT'}, 'scan_all_ips': {'type': 'boolean'}, 'source_ip': {'type': 'string'}, 'timeout': {'type': 'integer', 'description': 'ms prima del timeout'}, 'retries': {'type': 'integer'}, 'warmup_time': {'type': 'integer'}, 'verify': {'type': 'boolean', 'description': 'verifica TCP aggiuntiva sulle porte trovate'}, 'passive': {'type': 'boolean', 'description': 'enumerazione passiva via Shodan InternetDB'}}},
    },
    {
        "name": 'run_katana',
        "description": 'Crawling/spidering di un target con katana (projectdiscovery), incluso parsing JS. Richiede approvazione utente.',
        "category": 'recon',
        "handler": {"type": "python", "module": "mcp.default", "function": 'run_katana'},
        "input_schema": {'type': 'object', 'properties': {'url': {'type': 'string'}, 'list_file': {'type': 'string'}, 'resolvers': {'type': 'array', 'items': {'type': 'string'}}, 'depth': {'type': 'integer', 'description': 'default 3'}, 'js_crawl': {'type': 'boolean', 'description': 'crawling/parsing endpoint nei file JS'}, 'jsluice': {'type': 'boolean', 'description': 'parsing avanzato JS (memory intensive)'}, 'crawl_duration': {'type': 'string', 'description': "es. '30s','5m'"}, 'known_files': {'type': 'string', 'enum': ['all', 'robotstxt', 'sitemapxml']}, 'max_response_size': {'type': 'integer'}, 'timeout': {'type': 'integer'}, 'retry': {'type': 'integer'}, 'automatic_form_fill': {'type': 'boolean'}, 'form_extraction': {'type': 'boolean', 'description': 'estrae form/input/textarea/select in output jsonl'}, 'proxy': {'type': 'string'}, 'headers': {'type': 'array', 'items': {'type': 'string'}, 'description': "'Header: value'"}, 'strategy': {'type': 'string', 'enum': ['depth-first', 'breadth-first']}, 'ignore_query_params': {'type': 'boolean'}, 'exclude': {'type': 'array', 'items': {'type': 'string'}, 'description': "'cdn','private-ips',cidr,ip,regex"}, 'headless': {'type': 'boolean'}, 'system_chrome': {'type': 'boolean'}, 'show_browser': {'type': 'boolean'}, 'output_file': {'type': 'string', 'description': "opzionale, SOLO il nome file desiderato: il path viene reindirizzato in app/outputs e il contenuto è comunque ritornato nel result sotto 'output_files'"}}},
    },
    {
        "name": 'run_dirsearch',
        "description": 'Content discovery (bruteforce mirato di path/file) con dirsearch. Richiede approvazione utente: usalo solo su indicazione esplicita, non a tappeto.',
        "category": 'recon',
        "handler": {"type": "python", "module": "mcp.default", "function": 'run_dirsearch'},
        "input_schema": {'type': 'object', 'properties': {'url': {'type': 'string'}, 'extensions': {'type': 'array', 'items': {'type': 'string'}, 'description': "es. ['php','html','js']"}, 'wordlist': {'type': 'string'}, 'threads': {'type': 'integer'}, 'recursive': {'type': 'boolean'}, 'recursion_depth': {'type': 'integer'}, 'recursion_status': {'type': 'string'}, 'exclude_status': {'type': 'string', 'description': "es. '301,500-599'"}, 'include_status': {'type': 'string'}, 'exclude_sizes': {'type': 'string'}, 'exclude_text': {'type': 'string'}, 'exclude_regex': {'type': 'string'}, 'timeout': {'type': 'integer'}, 'delay': {'type': 'number'}, 'headers': {'type': 'array', 'items': {'type': 'string'}}, 'user_agent': {'type': 'string'}, 'random_agent': {'type': 'boolean'}, 'follow_redirects': {'type': 'boolean'}, 'force_extensions': {'type': 'boolean'}, 'cookie': {'type': 'string'}, 'output_file': {'type': 'string', 'description': "opzionale, SOLO il nome file desiderato: il path viene reindirizzato in app/outputs e il contenuto è comunque ritornato nel result sotto 'output_files'"}, 'output_format': {'type': 'string', 'enum': ['plain', 'simple', 'json', 'xml', 'md', 'csv', 'html']}}, 'required': ['url']},
    },
    {
        "name": 'run_netcat_probe',
        "description": 'Probe puntuale di UNA porta con netcat (verifica apertura / banner grabbing). Richiede approvazione utente.',
        "category": 'recon',
        "handler": {"type": "python", "module": "mcp.default", "function": 'run_netcat_probe'},
        "input_schema": {'type': 'object', 'properties': {'target': {'type': 'string'}, 'port': {'type': 'integer'}, 'udp': {'type': 'boolean'}, 'scan_only': {'type': 'boolean', 'description': '-z: verifica solo apertura, non scambia dati (default true)'}, 'verbose': {'type': 'boolean'}, 'wait_seconds': {'type': 'integer', 'default': 5}}, 'required': ['target', 'port']},
    },
    {
        "name": 'run_bbot',
        "description": "Scan OSINT/recon modulare con bbot (Bighuge BLS OSINT Tool). IMPORTANTE: il preset 'kitchen-sink' è bloccato lato codice (troppo ampio/aggressivo). Specifica sempre moduli/flag/preset mirati. Richiede approvazione utente.",
        "category": 'recon',
        "handler": {"type": "python", "module": "mcp.default", "function": 'run_bbot'},
        "input_schema": {'type': 'object', 'properties': {'targets': {'type': 'array', 'items': {'type': 'string'}}, 'whitelist': {'type': 'array', 'items': {'type': 'string'}}, 'blacklist': {'type': 'array', 'items': {'type': 'string'}}, 'strict_scope': {'type': 'boolean'}, 'name': {'type': 'string'}, 'modules': {'type': 'array', 'items': {'type': 'string'}}, 'exclude_modules': {'type': 'array', 'items': {'type': 'string'}}, 'flags': {'type': 'array', 'items': {'type': 'string'}, 'description': "es. ['subdomain-enum','passive']"}, 'require_flags': {'type': 'array', 'items': {'type': 'string'}}, 'exclude_flags': {'type': 'array', 'items': {'type': 'string'}}, 'preset': {'type': 'array', 'items': {'type': 'string'}, 'description': "MAI 'kitchen-sink' (bloccato)"}, 'config': {'type': 'array', 'items': {'type': 'string'}, 'description': "'key=value'"}, 'output_dir': {'type': 'string', 'description': "opzionale, SOLO il nome cartella desiderata: reindirizzata in app/outputs e i file prodotti sono ritornati nel result sotto 'output_files'"}, 'output_modules': {'type': 'array', 'items': {'type': 'string'}}, 'json_output': {'type': 'boolean', 'default': True}, 'allow_deadly': {'type': 'boolean', 'description': 'abilita moduli potenzialmente distruttivi, usare con estrema cautela'}, 'verbose': {'type': 'boolean'}, 'debug': {'type': 'boolean'}, 'silent': {'type': 'boolean'}, 'force': {'type': 'boolean'}, 'yes': {'type': 'boolean', 'default': True}, 'dry_run': {'type': 'boolean'}, 'proxy': {'type': 'string'}, 'custom_headers': {'type': 'array', 'items': {'type': 'string'}}, 'custom_cookies': {'type': 'array', 'items': {'type': 'string'}}, 'user_agent': {'type': 'string'}, 'fast_mode': {'type': 'boolean'}, 'exclude_cdn': {'type': 'boolean'}}, 'required': ['targets']},
    },
    {
        "name": 'run_whatweb',
        "description": 'Fingerprinting di tecnologie web (CMS, framework, server) con whatweb. Utile per capire se un target è WordPress prima di usare wpscan. Richiede approvazione utente.',
        "category": 'recon',
        "handler": {"type": "python", "module": "mcp.default", "function": 'run_whatweb'},
        "input_schema": {'type': 'object', 'properties': {'targets': {'type': 'array', 'items': {'type': 'string'}}, 'aggression': {'type': 'integer', 'enum': [1, 2, 3, 4], 'description': '1=passive .. 4=aggressive'}, 'plugins': {'type': 'array', 'items': {'type': 'string'}}, 'user_agent': {'type': 'string'}, 'headers': {'type': 'array', 'items': {'type': 'string'}}, 'basic_auth': {'type': 'string', 'description': "'user:pass'"}, 'max_threads': {'type': 'integer'}, 'open_timeout': {'type': 'integer'}, 'read_timeout': {'type': 'integer'}, 'wait': {'type': 'integer'}, 'proxy': {'type': 'string'}, 'no_errors': {'type': 'boolean'}, 'verbose': {'type': 'boolean'}, 'log_json': {'type': 'string', 'description': "opzionale, SOLO nome file: reindirizzato in app/outputs, contenuto ritornato nel result sotto 'output_files'"}, 'log_brief': {'type': 'string', 'description': "opzionale, SOLO nome file: reindirizzato in app/outputs, contenuto ritornato nel result sotto 'output_files'"}}, 'required': ['targets']},
    },
    {
        "name": 'run_enum4linux',
        "description": 'Enumerazione SMB/NetBIOS/RPC su target Windows/Samba con enum4linux. Richiede approvazione utente.',
        "category": 'recon',
        "handler": {"type": "python", "module": "mcp.default", "function": 'run_enum4linux'},
        "input_schema": {'type': 'object', 'properties': {'target': {'type': 'string'}, 'all_simple': {'type': 'boolean', 'description': "-a, enumerazione base completa (default se nessun'altra opzione è specificata)"}, 'users': {'type': 'boolean'}, 'machine_list': {'type': 'boolean'}, 'netbios_names': {'type': 'boolean'}, 'shares': {'type': 'boolean'}, 'password_policy': {'type': 'boolean'}, 'groups': {'type': 'boolean'}, 'detailed': {'type': 'boolean', 'description': 'output dettagliato con -U/-S'}, 'rid_cycling': {'type': 'boolean'}, 'rid_range': {'type': 'string', 'description': "es. '500-550,1000-1050'"}, 'known_username': {'type': 'string'}, 'workgroup': {'type': 'string'}, 'verbose': {'type': 'boolean'}, 'username': {'type': 'string', 'description': 'per bind autenticato (opzionale)'}, 'password': {'type': 'string'}}, 'required': ['target']},
    },
    {
        "name": 'run_wpscan',
        "description": 'Enumerazione WordPress (plugin, temi, utenti, backup config, db export) con wpscan. Usalo SOLO dopo aver rilevato indizi di WordPress (es. via run_whatweb o parse_uploaded_file: /wp-content/, /wp-json/, meta generator). Richiede approvazione utente.',
        "category": 'recon',
        "handler": {"type": "python", "module": "mcp.default", "function": 'run_wpscan'},
        "input_schema": {'type': 'object', 'properties': {'url': {'type': 'string'}, 'enumerate': {'type': 'array', 'items': {'type': 'string'}, 'description': "vp,ap,p,vt,at,t,tt,cb,dbe,u,m (es. 'u1-50' per range utenti)"}, 'plugins_detection': {'type': 'string', 'enum': ['mixed', 'passive', 'aggressive']}, 'plugins_version_detection': {'type': 'string', 'enum': ['mixed', 'passive', 'aggressive']}, 'api_token': {'type': 'string', 'description': 'token wpscan.com per dati di vulnerabilità'}, 'user_agent': {'type': 'string'}, 'random_user_agent': {'type': 'boolean'}, 'max_threads': {'type': 'integer'}, 'request_timeout': {'type': 'integer'}, 'connect_timeout': {'type': 'integer'}, 'disable_tls_checks': {'type': 'boolean'}, 'stealthy': {'type': 'boolean', 'description': 'riduce aggressività/rumorosità'}, 'force': {'type': 'boolean', 'description': 'forza lo scan anche se non sembra WordPress'}, 'output_file': {'type': 'string', 'description': "opzionale, SOLO il nome file desiderato: il path viene reindirizzato in app/outputs e il contenuto è comunque ritornato nel result sotto 'output_files'"}, 'output_format': {'type': 'string', 'enum': ['cli', 'json', 'cli-no-colour']}, 'verbose': {'type': 'boolean'}}, 'required': ['url']},
    },
    {
        "name": 'run_waymore',
        "description": 'URL/response discovery da archivi pubblici (Wayback, CommonCrawl, OTX, URLScan, VirusTotal) con waymore. Richiede approvazione utente.',
        "category": 'recon',
        "handler": {"type": "python", "module": "mcp.default", "function": 'run_waymore'},
        "input_schema": {'type': 'object', 'properties': {'input_target': {'type': 'string', 'description': 'dominio o dominio+path'}, 'no_subs': {'type': 'boolean'}, 'mode': {'type': 'string', 'enum': ['U', 'R', 'B'], 'description': 'U=solo URL, R=solo risposte, B=entrambi'}, 'output_urls': {'type': 'string', 'description': "opzionale, SOLO nome file: reindirizzato in app/outputs, contenuto ritornato nel result sotto 'output_files'"}, 'output_responses': {'type': 'string', 'description': "opzionale, SOLO nome cartella: reindirizzata in app/outputs, file ritornati nel result sotto 'output_files'"}, 'filter_responses_only': {'type': 'boolean'}, 'from_date': {'type': 'string', 'description': 'yyyyMMddhhmmss'}, 'to_date': {'type': 'string', 'description': 'yyyyMMddhhmmss'}, 'capture_interval': {'type': 'string', 'enum': ['h', 'd', 'm', 'none']}, 'regex_after': {'type': 'string'}, 'limit': {'type': 'integer'}, 'limit_to_country_codes': {'type': 'string'}, 'limit_to_year': {'type': 'string'}, 'exclude_wayback': {'type': 'boolean'}, 'exclude_commoncrawl': {'type': 'boolean'}, 'exclude_otx': {'type': 'boolean'}, 'exclude_urlscan': {'type': 'boolean'}, 'exclude_virustotal': {'type': 'boolean'}, 'keywords_only': {'type': 'boolean'}, 'threads': {'type': 'integer'}, 'processes': {'type': 'integer'}, 'retries': {'type': 'integer'}, 'verbose': {'type': 'boolean'}}, 'required': ['input_target']},
    },
    {
        "name": 'run_dig',
        "description": "Query DNS puntuale con dig. Richiede approvazione utente (anche se poco invasivo, resta un'interrogazione attiva verso infrastruttura DNS).",
        "category": 'recon',
        "handler": {"type": "python", "module": "mcp.default", "function": 'run_dig'},
        "input_schema": {'type': 'object', 'properties': {'name': {'type': 'string', 'description': 'hostname o IP (con reverse=true)'}, 'record_type': {'type': 'string', 'description': 'A, AAAA, MX, TXT, NS, CNAME, SOA, ANY...'}, 'server': {'type': 'string', 'description': "resolver da interrogare, es. '8.8.8.8'"}, 'port': {'type': 'integer'}, 'reverse': {'type': 'boolean', 'description': '-x, per PTR lookup su un IP'}, 'short': {'type': 'boolean', 'default': True}, 'trace': {'type': 'boolean'}, 'ipv4_only': {'type': 'boolean'}, 'ipv6_only': {'type': 'boolean'}, 'tries': {'type': 'integer'}, 'timeout': {'type': 'integer'}}, 'required': ['name']},
    },
    {
        "name": 'run_kiterunner_scan',
        "description": "Content discovery contestuale per API con kiterunner (binario 'kr'), modalità 'scan' su route note. Richiede approvazione utente.",
        "category": 'recon',
        "handler": {"type": "python", "module": "mcp.default", "function": 'run_kiterunner_scan'},
        "input_schema": {'type': 'object', 'properties': {'target': {'type': 'string'}, 'wordlist': {'type': 'string', 'description': 'file .kite locale'}, 'api_wordlist': {'type': 'string', 'description': "es. 'apiroutes-210328:20000' (wordlist assetnote + maxlength opzionale)"}, 'headers': {'type': 'array', 'items': {'type': 'string'}}, 'methods': {'type': 'array', 'items': {'type': 'string'}}, 'max_connection_per_host': {'type': 'integer'}, 'max_jobs': {'type': 'integer'}, 'delay': {'type': 'string'}, 'timeout': {'type': 'string'}, 'fail_status_codes': {'type': 'string', 'description': "es. '400,401,404,403,501,502,426,411'"}, 'ignore_length': {'type': 'integer'}, 'user_agent': {'type': 'string'}, 'insecure': {'type': 'boolean'}, 'quiet': {'type': 'boolean'}, 'output_format': {'type': 'string', 'enum': ['json', 'text', 'pretty']}}, 'required': ['target']},
    },
    {
        "name": 'run_amass_enum',
        "description": 'Subdomain enumeration + network mapping con amass (OWASP). Richiede approvazione utente.',
        "category": 'recon',
        "handler": {"type": "python", "module": "mcp.default", "function": 'run_amass_enum'},
        "input_schema": {'type': 'object', 'properties': {'domain': {'type': 'string'}, 'passive': {'type': 'boolean', 'description': 'solo fonti dati, nessuna validazione DNS'}, 'active': {'type': 'boolean', 'description': 'certificati TLS, zone transfer, crawling'}, 'brute': {'type': 'boolean', 'description': 'brute force subdomain con wordlist'}, 'wordlist': {'type': 'string'}, 'min_for_recursive': {'type': 'integer'}, 'norecursive': {'type': 'boolean'}, 'noalts': {'type': 'boolean'}, 'ports': {'type': 'string', 'description': "es. '80,443,8080' (con active)"}, 'resolvers': {'type': 'string'}, 'resolvers_file': {'type': 'string'}, 'exclude_sources': {'type': 'string'}, 'include_sources': {'type': 'string'}, 'show_sources': {'type': 'boolean'}, 'show_ip': {'type': 'boolean'}, 'timeout_minutes': {'type': 'integer'}, 'output_file': {'type': 'string', 'description': "opzionale, SOLO il nome file desiderato: il path viene reindirizzato in app/outputs e il contenuto è comunque ritornato nel result sotto 'output_files'"}, 'json_output': {'type': 'string', 'description': "path del file JSON di output: SOLO il nome file viene considerato, reindirizzato in app/outputs e ritornato nel result sotto 'output_files'"}}, 'required': ['domain']},
    },
    {
        "name": 'run_assetfinder',
        "description": 'Subdomain/asset discovery passiva e minimale con assetfinder. Richiede approvazione utente.',
        "category": 'recon',
        "handler": {"type": "python", "module": "mcp.default", "function": 'run_assetfinder'},
        "input_schema": {'type': 'object', 'properties': {'domain': {'type': 'string'}, 'subs_only': {'type': 'boolean', 'default': True, 'description': 'mostra solo subdomain, non altri asset correlati'}}, 'required': ['domain']},
    },
    {
        "name": 'run_gau',
        "description": 'URL discovery da archivi pubblici (Wayback, CommonCrawl, OTX, URLScan) con gau. Richiede approvazione utente.',
        "category": 'recon',
        "handler": {"type": "python", "module": "mcp.default", "function": 'run_gau'},
        "input_schema": {'type': 'object', 'properties': {'domains': {'type': 'array', 'items': {'type': 'string'}}, 'subs': {'type': 'boolean'}, 'providers': {'type': 'array', 'items': {'type': 'string'}, 'description': 'wayback,commoncrawl,otx,urlscan'}, 'blacklist': {'type': 'array', 'items': {'type': 'string'}, 'description': "estensioni da escludere, es. ['png','jpg']"}, 'from_date': {'type': 'string', 'description': 'YYYYMM'}, 'to_date': {'type': 'string', 'description': 'YYYYMM'}, 'match_status_codes': {'type': 'array', 'items': {'type': 'string'}}, 'filter_status_codes': {'type': 'array', 'items': {'type': 'string'}}, 'match_mime_types': {'type': 'array', 'items': {'type': 'string'}}, 'filter_mime_types': {'type': 'array', 'items': {'type': 'string'}}, 'filter_params': {'type': 'boolean', 'description': 'rimuove varianti di parametri dello stesso endpoint'}, 'threads': {'type': 'integer'}, 'retries': {'type': 'integer'}, 'timeout': {'type': 'integer'}, 'json_output': {'type': 'boolean', 'default': True}, 'verbose': {'type': 'boolean'}}, 'required': ['domains']},
    },
    {
        "name": 'run_theharvester',
        "description": 'OSINT gathering (nomi, email, subdomain, IP, URL) da fonti pubbliche con theHarvester. Richiede approvazione utente.',
        "category": 'recon',
        "handler": {"type": "python", "module": "mcp.default", "function": 'run_theharvester'},
        "input_schema": {'type': 'object', 'properties': {'domain': {'type': 'string'}, 'sources': {'type': 'array', 'items': {'type': 'string'}, 'description': "es. ['crtsh','hackertarget','otx']; default ['crtsh'] se omesso"}, 'limit': {'type': 'integer'}, 'start': {'type': 'integer'}, 'dns_resolve': {'type': 'boolean'}, 'dns_lookup': {'type': 'boolean', 'description': 'reverse DNS sui range /24 scoperti'}, 'dns_brute': {'type': 'boolean', 'description': 'brute force DNS attivo: solo su target autorizzato'}, 'dns_server': {'type': 'string'}, 'filename': {'type': 'string', 'description': "prefisso/nome file di output: SOLO il basename viene considerato, reindirizzato in app/outputs e ritornato nel result sotto 'output_files'"}, 'shodan': {'type': 'boolean'}, 'proxies': {'type': 'boolean'}, 'virtual_host': {'type': 'boolean'}, 'google_dork': {'type': 'boolean'}, 'screenshot_dir': {'type': 'string', 'description': "opzionale, SOLO nome cartella: reindirizzata in app/outputs, file ritornati nel result sotto 'output_files'"}}, 'required': ['domain']},
    },
    {
        "name": 'run_nuclei',
        "description": "Vulnerability scanning basato su template YAML (misconfig, CVE, exposure, default credentials, ecc.) con nuclei (projectdiscovery). Usa la cartella di template già presente sulla macchina se 'templates' non è specificato. Richiede approvazione utente.",
        "category": 'recon',
        "handler": {"type": "python", "module": "mcp.default", "function": 'run_nuclei'},
        "input_schema": {'type': 'object', 'properties': {'target': {'type': ['string', 'array'], 'items': {'type': 'string'}, 'description': 'singolo target o lista di target diretti'}, 'list_file': {'type': 'string', 'description': 'file con lista di target, uno per riga'}, 'templates': {'type': 'array', 'items': {'type': 'string'}, 'description': 'path espliciti a template/cartelle; se omesso usa il default di nuclei (es. ~/nuclei-templates)'}, 'template_url': {'type': 'array', 'items': {'type': 'string'}}, 'exclude_templates': {'type': 'array', 'items': {'type': 'string'}}, 'tags': {'type': 'array', 'items': {'type': 'string'}, 'description': "es. ['misconfig','exposure']"}, 'exclude_tags': {'type': 'array', 'items': {'type': 'string'}}, 'severity': {'type': 'array', 'items': {'type': 'string'}, 'description': 'info,low,medium,high,critical'}, 'exclude_severity': {'type': 'array', 'items': {'type': 'string'}}, 'author': {'type': 'array', 'items': {'type': 'string'}}, 'exclude_matchers': {'type': 'array', 'items': {'type': 'string'}}, 'rate_limit': {'type': 'integer', 'description': 'richieste/secondo'}, 'bulk_size': {'type': 'integer', 'description': 'host in parallelo per template'}, 'concurrency': {'type': 'integer', 'description': 'template in parallelo'}, 'timeout': {'type': 'integer', 'description': 'timeout nuclei per singola richiesta, in secondi'}, 'retries': {'type': 'integer'}, 'headers': {'type': 'array', 'items': {'type': 'string'}}, 'proxy': {'type': 'string'}, 'follow_redirects': {'type': 'boolean'}, 'passive': {'type': 'boolean', 'description': 'input già come response/HAR, non un target live'}, 'new_templates': {'type': 'boolean', 'description': "solo i template aggiunti nell'ultima release"}, 'no_interactsh': {'type': 'boolean', 'description': 'disabilita interactsh per OOB (utile senza egress)'}, 'update_templates': {'type': 'boolean', 'description': 'aggiorna la cartella dei template prima dello scan'}, 'output_file': {'type': 'string', 'description': "opzionale, SOLO il nome file desiderato: il path viene reindirizzato in app/outputs e il contenuto è comunque ritornato nel result sotto 'output_files'"}}},
    },
]


# Tool di ricognizione aggiunti successivamente a quelli storici. Erano già
# disponibili come funzioni Python e nella tab "Scansioni manuali", ma non
# erano dichiarati come tool MCP: l'agente e le pipeline non potevano
# richiamarli (e lo scope enforcement li vedeva come tool sconosciuti).
TOOLS += [
    _decl(
        "run_dnsx",
        "Risoluzione e probing DNS con dnsx (projectdiscovery).",
        "recon",
        "run_dnsx",
        {
            "domain": {"type": "string"},
            "list_file": {"type": "string", "description": "file con domini, uno per riga"},
            "record_types": {"type": "array", "items": {"type": "string"}},
            "resolvers": {"type": "array", "items": {"type": "string"}},
            "wildcard_threshold": {"type": "integer"},
            "wildcard_domain": {"type": "string"},
            "threads": {"type": "integer"},
            "rate_limit": {"type": "integer"},
            "retries": {"type": "integer"},
            "resp": {"type": "boolean"},
            "resp_only": {"type": "boolean"},
            "a": {"type": "boolean"},
            "aaaa": {"type": "boolean"},
            "cname": {"type": "boolean"},
            "mx": {"type": "boolean"},
            "ns": {"type": "boolean"},
            "txt": {"type": "boolean"},
            "srv": {"type": "boolean"},
            "ptr": {"type": "boolean"},
            "soa": {"type": "boolean"},
            "axfr": {"type": "boolean"},
            "caa": {"type": "boolean"},
        },
    ),
    _decl(
        "run_massdns",
        "Risoluzione DNS massiva ad alte prestazioni con massdns.",
        "recon",
        "run_massdns",
        {
            "list_file": {"type": "string", "description": "file con domini, uno per riga"},
            "resolvers_file": {"type": "string"},
            "record_type": {"type": "string", "default": "A"},
            "output_file": {"type": "string"},
            "output_path": {"type": "string"},
            "socket_count": {"type": "integer"},
            "hashmap_size": {"type": "integer"},
            "resolve_count": {"type": "integer"},
            "interval_ms": {"type": "integer"},
            "quiet": {"type": "boolean", "default": True},
            "retry": {"type": "string"},
            "status_format": {"type": "boolean"},
        },
        required=("list_file", "resolvers_file"),
    ),
    _decl(
        "run_puredns",
        "Bruteforce/risoluzione DNS con wildcard filtering tramite puredns.",
        "recon",
        "run_puredns",
        {
            "mode": {"type": "string", "enum": ["resolve", "bruteforce"]},
            "target": {"type": "string"},
            "wordlist": {"type": "string"},
            "resolvers": {"type": "string"},
            "resolvers_trusted": {"type": "string"},
            "wildcard_tests": {"type": "integer"},
            "wildcard_batch": {"type": "integer"},
            "skip_wildcard_filter": {"type": "boolean"},
            "skip_validation": {"type": "boolean"},
            "rate_limit": {"type": "integer"},
            "rate_limit_trusted": {"type": "integer"},
            "write_file": {"type": "string"},
            "write_wildcards_file": {"type": "string"},
            "write_massdns_file": {"type": "string"},
            "quiet": {"type": "boolean", "default": True},
        },
        required=("mode", "target"),
    ),
    _decl(
        "run_dnsrecon",
        "Enumerazione DNS (record, zone transfer, brute force) con dnsrecon.",
        "recon",
        "run_dnsrecon",
        {
            "domain": {"type": "string"},
            "name_server": {"type": "string"},
            "record_type": {"type": "string"},
            "wordlist": {"type": "string"},
            "threads": {"type": "integer"},
            "enumerate_axfr": {"type": "boolean"},
            "tcp": {"type": "boolean"},
            "output_file": {"type": "string"},
            "output_format": {"type": "string", "enum": ["xml", "json", "csv"]},
            "iw": {"type": "boolean"},
            "disable_check_bindversion": {"type": "boolean"},
        },
        required=("domain",),
    ),
    _decl(
        "run_asnmap",
        "Mappa ASN/organizzazioni/IP a range di rete con asnmap.",
        "recon",
        "run_asnmap",
        {
            "asn": {"type": "string"},
            "domain": {"type": "string"},
            "ip": {"type": "string"},
            "org": {"type": "string"},
            "list_file": {"type": "string"},
            "output_file": {"type": "string"},
        },
    ),
    _decl(
        "run_uncover",
        "Ricerca asset esposti tramite motori (Shodan, Censys, FOFA, ...) con uncover.",
        "recon",
        "run_uncover",
        {
            "query": {"type": ["string", "array"], "items": {"type": "string"}},
            "query_file": {"type": "string"},
            "engines": {"type": "array", "items": {"type": "string"}},
            "fields": {"type": "string"},
            "limit": {"type": "integer"},
            "output_file": {"type": "string"},
            "json_output": {"type": "boolean", "default": True},
            "rate_limit": {"type": "integer"},
            "timeout": {"type": "integer"},
            "retry": {"type": "integer"},
        },
    ),
    _decl(
        "run_gowitness",
        "Screenshot di URL/host con gowitness (singolo URL o lista).",
        "offensive",
        "run_gowitness",
        {
            "list_file": {"type": "string"},
            "url": {"type": "string"},
            "threads": {"type": "integer"},
            "timeout": {"type": "integer"},
            "delay": {"type": "integer"},
            "resolution_x": {"type": "integer"},
            "resolution_y": {"type": "integer"},
            "user_agent": {"type": "string"},
            "screenshot_path": {"type": "string"},
            "write_db": {"type": "boolean"},
            "disable_tls_validation": {"type": "boolean"},
        },
    ),
    _decl(
        "run_testssl",
        "Analisi TLS/SSL (protocolli, cipher, vulnerabilità, header) con testssl.sh.",
        "offensive",
        "run_testssl",
        {
            "target": {"type": "string"},
            "fast": {"type": "boolean"},
            "protocols": {"type": "boolean"},
            "vulnerabilities": {"type": "boolean"},
            "headers": {"type": "boolean"},
            "ciphers": {"type": "boolean"},
            "full_cert_info": {"type": "boolean"},
            "output_file": {"type": "string"},
            "output_format": {"type": "string", "enum": ["json", "csv", "html"]},
            "warnings_off": {"type": "boolean"},
            "quiet": {"type": "boolean", "default": True},
            "color": {"type": "boolean"},
        },
        required=("target",),
    ),
    _decl(
        "run_wafw00f",
        "Rilevamento WAF con wafw00f.",
        "offensive",
        "run_wafw00f",
        {
            "url": {"type": "string"},
            "find_all": {"type": "boolean"},
            "proxy": {"type": "string"},
            "headers_file": {"type": "string"},
            "output_file": {"type": "string"},
            "output_format": {"type": "string"},
            "verbose": {"type": "boolean"},
        },
        required=("url",),
    ),
    _decl(
        "run_arjun",
        "Scoperta parametri HTTP con arjun (singolo URL o lista).",
        "offensive",
        "run_arjun",
        {
            "url": {"type": "string"},
            "list_file": {"type": "string"},
            "method": {"type": "string"},
            "wordlist": {"type": "string"},
            "threads": {"type": "integer"},
            "delay": {"type": "number"},
            "stable": {"type": "boolean"},
            "rate_limit": {"type": "integer"},
            "headers": {"type": "array", "items": {"type": "string"}},
            "include_str": {"type": "string"},
            "chunk_size": {"type": "integer"},
            "timeout": {"type": "integer"},
            "output_file": {"type": "string"},
            "passive": {"type": "boolean"},
        },
    ),
    _decl(
        "run_subjs",
        "Estrae URL/JS da una lista di URL o da input diretto con subjs.",
        "recon",
        "run_subjs",
        {
            "list_file": {"type": "string"},
            "concurrency": {"type": "integer"},
            "timeout": {"type": "integer"},
            "user_agent": {"type": "string"},
            "input_data": {"type": "array", "items": {"type": "string"}},
        },
    ),
    _decl(
        "run_linkfinder",
        "Estrae endpoint/link da file JavaScript o da un URL con linkfinder.",
        "recon",
        "run_linkfinder",
        {
            "input_target": {"type": "string"},
            "output_file": {"type": "string"},
            "regex": {"type": "string"},
            "domain_scope": {"type": "string"},
            "cookies": {"type": "string"},
            "burp_mode": {"type": "boolean"},
        },
        required=("input_target",),
    ),
    _decl(
        "run_github_subdomains",
        "Subdomain enumeration tramite ricerca GitHub con github-subdomains.",
        "recon",
        "run_github_subdomains",
        {
            "domain": {"type": "string"},
            "tokens_file": {"type": "string"},
            "token": {"type": "string"},
            "output_file": {"type": "string"},
            "raw": {"type": "boolean"},
            "extended": {"type": "boolean"},
            "quick": {"type": "boolean"},
        },
        required=("domain",),
    ),
    _decl(
        "run_cloud_enum",
        "Enumerazione di storage/asset cloud (AWS, Azure, GCP) con cloud_enum.",
        "recon",
        "run_cloud_enum",
        {
            "keyword": {"type": ["string", "array"], "items": {"type": "string"}},
            "keyword_file": {"type": "string"},
            "mutations_file": {"type": "string"},
            "platforms": {"type": "array", "items": {"type": "string"}},
            "resolvers_file": {"type": "string"},
            "threads": {"type": "integer"},
            "output_file": {"type": "string"},
            "quickscan": {"type": "boolean"},
            "disable_aws": {"type": "boolean"},
            "disable_azure": {"type": "boolean"},
            "disable_gcp": {"type": "boolean"},
        },
    ),
    _decl(
        "run_fav_up",
        "Fingerprint di favicon e ricerca asset correlati con favUp.",
        "recon",
        "run_fav_up",
        {
            "url": {"type": "string"},
            "favicon_file": {"type": "string"},
            "shodan_api_key": {"type": "string"},
            "silent": {"type": "boolean"},
        },
    ),
    _decl(
        "run_subjack",
        "Rilevamento subdomain takeover con subjack su una lista di host.",
        "offensive",
        "run_subjack",
        {
            "list_file": {"type": "string"},
            "threads": {"type": "integer"},
            "timeout": {"type": "integer"},
            "fingerprints_file": {"type": "string"},
            "output_file": {"type": "string"},
            "ssl_check": {"type": "boolean"},
            "all_findings": {"type": "boolean"},
            "verbose": {"type": "boolean"},
        },
        required=("list_file",),
    ),
    _decl(
        "run_graphw00f",
        "Rilevamento del motore GraphQL e fingerprint con graphw00f.",
        "offensive",
        "run_graphw00f",
        {
            "url": {"type": "string"},
            "detect_only": {"type": "boolean"},
            "find_mode": {"type": "boolean"},
            "headers": {"type": "array", "items": {"type": "string"}},
            "proxy": {"type": "string"},
            "user_agent": {"type": "string"},
            "timeout": {"type": "integer"},
            "output_file": {"type": "string"},
        },
        required=("url",),
    ),
]
