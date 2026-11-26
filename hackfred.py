import subprocess
import threading
import time
import signal
import sys
import shlex
from pathlib import Path

banner = r"""
       .'.'
      .'-'.
  .  (  o O)
   \_ `  _,   _
-.___'.) ( ,-'
     '-.O.'-..-..       hackfred
 ./\/\/ | \_.-._
        ;
     ._/
"""

BASE_DIR = Path(__file__).resolve().parent

VENV_PYTHON = BASE_DIR / ".venv2" / "bin" / "python"
BACKEND = BASE_DIR / "backend" / "run.py"
TUI_DIR = BASE_DIR / "tui"
TUI_CMD = "bun run start"

LOG_DIR = BASE_DIR / "backend-logs"

processes = []
_log_threads = []
_backend_log_file = None
_tui_process = None


def _stream_output(proc: subprocess.Popen, label: str) -> None:
    try:
        for line in iter(proc.stdout.readline, ""):
            if not line:
                break
            print(f"[{label}] {line.rstrip()}", flush=True)
    except (ValueError, OSError):
        pass


def _open_tui_terminal() -> None:
    global _tui_process
    if not TUI_DIR.exists():
        print(f"Avviso: cartella TUI non trovata → {TUI_DIR}")
        _tui_process = None
        return

    print("Avvio TUI (stesso terminale)...")
    p_tui = subprocess.Popen(
        shlex.split(TUI_CMD),
        cwd=str(TUI_DIR),
    )
    processes.append(p_tui)
    _tui_process = p_tui


def start():
    global _backend_log_file, _tui_process

    if not VENV_PYTHON.exists():
        print(f"Errore: Python del venv non trovato → {VENV_PYTHON}")
        sys.exit(1)

    if not BACKEND.exists():
        print(f"Errore: backend non trovato → {BACKEND}")
        sys.exit(1)

    # Cartella dei log del backend (relativa al repo)
    log_dir = LOG_DIR
    log_dir.mkdir(parents=True, exist_ok=True)
    backend_log_path = log_dir / "backend.log"
    _backend_log_file = open(backend_log_path, "a", encoding="utf-8", buffering=1)

    print("Avvio backend...")
    p_backend = subprocess.Popen(
        [str(VENV_PYTHON), str(BACKEND)],
        cwd=str(BASE_DIR / "backend"),
        stdout=_backend_log_file,
        stderr=subprocess.STDOUT,
    )
    processes.append(p_backend)
    time.sleep(0.8)

    time.sleep(1.5)

    print("Hackfred avviato (solo TUI, frontend web rimosso).")

    _open_tui_terminal()


def stop():
    global _backend_log_file, _tui_process
    print("\nChiusura processi...")
    for p in processes:
        if p.poll() is None:
            try:
                p.send_signal(signal.SIGINT)
            except (ProcessLookupError, OSError):
                pass
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
    processes.clear()
    _tui_process = None
    if _backend_log_file is not None:
        try:
            _backend_log_file.close()
        except (ValueError, OSError):
            pass
        _backend_log_file = None
    print("Chiuso.")


if __name__ == "__main__":
    print(banner)
    try:
        start()
        if _tui_process is not None:
            _tui_process.wait()
        else:
            while True:
                time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        stop()
