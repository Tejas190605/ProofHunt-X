"""ProofHunt X Desktop Application Process Orchestrator for Windows.

Manages backend (FastAPI/Uvicorn) and frontend (Vite) process lifecycle,
health checks, log redirection, and browser launching.
"""
import argparse
import os
import subprocess
import sys
import time
import urllib.request
import webbrowser
from pathlib import Path

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent.parent.parent
DATA_DIR = WORKSPACE_ROOT / "data"
LOGS_DIR = DATA_DIR / "logs"
BACKEND_PID_FILE = DATA_DIR / "backend.pid"
FRONTEND_PID_FILE = DATA_DIR / "frontend.pid"
BACKEND_LOG = LOGS_DIR / "backend.log"
FRONTEND_LOG = LOGS_DIR / "frontend.log"

BACKEND_URL = "http://127.0.0.1:8000"
FRONTEND_URL = "http://127.0.0.1:5173"
HEALTH_URL = f"{BACKEND_URL}/api/v1/health/ready"


def is_port_listening(port: int) -> int | None:
    """Return owning PID if port is currently in LISTENING state, else None."""
    try:
        output = subprocess.check_output(
            ["powershell", "-NoProfile", "-Command",
             f"Get-NetTCPConnection -LocalPort {port} -State Listen -ErrorAction SilentlyContinue | Select-Object -ExpandProperty OwningProcess -First 1"],
            text=True,
            timeout=5
        ).strip()
        if output and output.isdigit():
            return int(output)
    except Exception:
        pass
    return None


def kill_pid(pid: int):
    """Safely terminate a process by PID."""
    try:
        subprocess.run(["taskkill", "/F", "/PID", str(pid)], capture_output=True)
    except Exception:
        pass


def check_health(timeout_sec: float = 1.0) -> dict | None:
    """Query the backend readiness endpoint."""
    try:
        req = urllib.request.Request(HEALTH_URL)
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
            if resp.status == 200:
                import json
                return json.loads(resp.read().decode("utf-8"))
    except Exception:
        return None


def start_services():
    """Start backend and frontend services, verify health, and open browser."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    LOGS_DIR.mkdir(parents=True, exist_ok=True)

    print("=" * 79)
    print("                    Starting ProofHunt X Desktop Suite")
    print("=" * 79)
    print()

    # Determine Python executable
    venv_python = WORKSPACE_ROOT / ".venv" / "Scripts" / "python.exe"
    python_exec = str(venv_python) if venv_python.exists() else sys.executable

    # Check port conflicts
    b_pid = is_port_listening(8000)
    f_pid = is_port_listening(5173)

    DETACHED_FLAGS = 0x00000008 | 0x00000200 if sys.platform == "win32" else 0

    if b_pid:
        print(f"[*] Backend already running on port 8000 (PID {b_pid}).")
        BACKEND_PID_FILE.write_text(str(b_pid))
    else:
        print(f"[*] Launching FastAPI Backend on {BACKEND_URL}...")
        backend_log_file = open(BACKEND_LOG, "a", encoding="utf-8")
        # Launch Uvicorn as independent detached background daemon
        proc = subprocess.Popen(
            [python_exec, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8000", "--log-level", "info"],
            cwd=str(WORKSPACE_ROOT / "backend"),
            stdout=backend_log_file,
            stderr=backend_log_file,
            creationflags=DETACHED_FLAGS,
            close_fds=True
        )
        BACKEND_PID_FILE.write_text(str(proc.pid))
        print(f"[OK] Backend process spawned (PID {proc.pid}). Logs: data/logs/backend.log")

    if f_pid:
        print(f"[*] Frontend already running on port 5173 (PID {f_pid}).")
        FRONTEND_PID_FILE.write_text(str(f_pid))
    else:
        print(f"[*] Launching Frontend Dev Server on {FRONTEND_URL}...")
        frontend_log_file = open(FRONTEND_LOG, "a", encoding="utf-8")
        npm_cmd = "npm.cmd" if sys.platform == "win32" else "npm"
        proc = subprocess.Popen(
            [npm_cmd, "run", "dev"],
            cwd=str(WORKSPACE_ROOT / "frontend"),
            stdout=frontend_log_file,
            stderr=frontend_log_file,
            creationflags=DETACHED_FLAGS,
            shell=True if sys.platform == "win32" else False,
            close_fds=True
        )
        FRONTEND_PID_FILE.write_text(str(proc.pid))
        print(f"[OK] Frontend process spawned (PID {proc.pid}). Logs: data/logs/frontend.log")

    # Wait for Backend Readiness Probe
    print("[*] Waiting for application services to report ready...")
    ready = False
    health_data = None
    for attempt in range(15):
        health_data = check_health(timeout_sec=1.0)
        if health_data and health_data.get("status") == "ready":
            ready = True
            break
        time.sleep(1.0)

    if ready:
        print(f"[OK] Backend health probe verified HTTP 200 Ready.")
        print(f"     Database Connected: {health_data.get('database_connected')} | WAL Mode: {health_data.get('wal_mode_active')}")
    else:
        print("[WARNING] Backend did not respond within 15 seconds. Please review data/logs/backend.log.")

    # Launch user's default browser
    print("[*] Opening ProofHunt X in your default browser...")
    webbrowser.open(FRONTEND_URL)

    print()
    print("=" * 79)
    print("[SUCCESS] ProofHunt X is running locally!")
    print()
    print(f"  * Web UI:        {FRONTEND_URL}")
    print(f"  * REST API:      {BACKEND_URL}")
    print(f"  * API Docs:      {BACKEND_URL}/docs")
    print(f"  * Health Check:  {HEALTH_URL}")
    print(f"  * Backend Log:   data/logs/backend.log")
    print(f"  * Frontend Log:  data/logs/frontend.log")
    print()
    print("To safely stop all services at any time, run:")
    print("  stop.bat")
    print("=" * 79)


def stop_services():
    """Stop all ProofHunt X processes and ensure ports 8000 and 5173 are free."""
    print("=" * 79)
    print("                    Stopping ProofHunt X Desktop Suite")
    print("=" * 79)
    print()

    stopped_count = 0

    # 1. Kill recorded PIDs
    for pid_file, name in [(BACKEND_PID_FILE, "backend"), (FRONTEND_PID_FILE, "frontend")]:
        if pid_file.exists():
            try:
                pid = int(pid_file.read_text().strip())
                print(f"[*] Stopping {name} process (PID {pid})...")
                kill_pid(pid)
                stopped_count += 1
            except Exception:
                pass
            finally:
                pid_file.unlink(missing_ok=True)

    # 2. Stop any remaining listeners on ports 8000 and 5173
    for port in [8000, 5173]:
        pid = is_port_listening(port)
        if pid:
            print(f"[*] Stopping residual listener on port {port} (PID {pid})...")
            kill_pid(pid)
            stopped_count += 1

    # 3. Double check ports
    time.sleep(1.0)
    p8000 = is_port_listening(8000)
    p5173 = is_port_listening(5173)

    print()
    print("=" * 79)
    if not p8000 and not p5173:
        print("[SUCCESS] ProofHunt X stopped cleanly. Ports 8000 and 5173 are completely free.")
    else:
        print(f"[WARNING] Residual listeners detected: 8000={p8000}, 5173={p5173}")
    print("=" * 79)


def status():
    """Display running status of ProofHunt X services."""
    b_pid = is_port_listening(8000)
    f_pid = is_port_listening(5173)
    health = check_health(timeout_sec=1.0)

    print("ProofHunt X Service Status:")
    print(f"  Backend (Port 8000):  {'RUNNING (PID ' + str(b_pid) + ')' if b_pid else 'STOPPED'}")
    print(f"  Frontend (Port 5173): {'RUNNING (PID ' + str(f_pid) + ')' if f_pid else 'STOPPED'}")
    print(f"  Readiness Health:     {'HEALTHY' if health and health.get('status') == 'ready' else 'UNREACHABLE'}")


def main():
    parser = argparse.ArgumentParser(description="ProofHunt X Desktop Runner")
    parser.add_argument("command", choices=["start", "stop", "status"], help="Action to perform")
    args = parser.parse_args()

    if args.command == "start":
        start_services()
    elif args.command == "stop":
        stop_services()
    elif args.command == "status":
        status()


if __name__ == "__main__":
    main()
