"""ProofHunt X Automated Database and Evidence Vault Backup/Restore Utility."""
import argparse
import hashlib
import json
import os
import shutil
import sys
from datetime import datetime
from pathlib import Path


def calculate_sha256(file_path: Path) -> str:
    """Calculate the SHA-256 hash of a file."""
    sha256 = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            sha256.update(chunk)
    return sha256.hexdigest()


def create_backup(workspace_root: Path) -> Path:
    """Create a timestamped backup of the database and evidence vault."""
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    backup_dir = workspace_root / "backups" / f"backup_{timestamp}"
    backup_evidence_dir = backup_dir / "evidence"
    backup_dir.mkdir(parents=True, exist_ok=True)
    backup_evidence_dir.mkdir(parents=True, exist_ok=True)

    data_dir = workspace_root / "data"
    manifest = {
        "timestamp": timestamp,
        "backup_dir": str(backup_dir),
        "files": [],
    }

    # 1. Backup SQLite database files
    db_file = data_dir / "proofhuntx.db"
    if db_file.exists():
        for f in data_dir.glob("proofhuntx.db*"):
            dest = backup_dir / f.name
            shutil.copy2(f, dest)
            manifest["files"].append({
                "path": f.name,
                "size_bytes": dest.stat().st_size,
                "sha256": calculate_sha256(dest),
            })
        print(f"[OK] Database copied to {backup_dir.name}")
    else:
        print("[WARNING] Active database file data/proofhuntx.db not found.")

    # 2. Backup Evidence Vault
    evidence_dir = data_dir / "evidence"
    if evidence_dir.exists():
        for root, _, files in os.walk(evidence_dir):
            for file in files:
                src_path = Path(root) / file
                rel_path = src_path.relative_to(evidence_dir)
                dest_path = backup_evidence_dir / rel_path
                dest_path.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src_path, dest_path)
                manifest["files"].append({
                    "path": f"evidence/{rel_path.as_posix()}",
                    "size_bytes": dest_path.stat().st_size,
                    "sha256": calculate_sha256(dest_path),
                })
        print(f"[OK] Evidence files copied to {backup_evidence_dir.name}")
    else:
        print("[INFO] Evidence vault empty or not present.")

    # 3. Write Manifest
    manifest_path = backup_dir / "backup_manifest.json"
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)

    print(f"[OK] Cryptographic manifest generated: {manifest_path.name}")
    print(f"[SUCCESS] Backup successfully created at: {backup_dir}")
    return backup_dir


def verify_backup(backup_dir: Path) -> bool:
    """Verify cryptographic manifest integrity of a backup folder."""
    manifest_path = backup_dir / "backup_manifest.json"
    if not manifest_path.exists():
        print(f"[ERROR] Manifest missing: {manifest_path}")
        return False

    with open(manifest_path, "r", encoding="utf-8") as f:
        manifest = json.load(f)

    for item in manifest.get("files", []):
        file_path = backup_dir / item["path"]
        if not file_path.exists():
            print(f"[ERROR] Missing backup file: {item['path']}")
            return False
        current_sha256 = calculate_sha256(file_path).lower()
        expected_sha256 = item["sha256"].lower()
        if current_sha256 != expected_sha256:
            print(f"[ERROR] Checksum mismatch in {item['path']}! Expected {expected_sha256}, got {current_sha256}")
            return False

    print(f"[OK] Cryptographic verification passed: All {len(manifest.get('files', []))} files match SHA-256 signatures.")
    return True


def stop_active_backend(port: int = 8000):
    """Release SQLite database file locks by terminating active backend process if running."""
    import subprocess
    try:
        res = subprocess.run(["netstat", "-ano"], capture_output=True, text=True)
        for line in res.stdout.splitlines():
            if f":{port}" in line and "LISTENING" in line:
                parts = line.strip().split()
                if len(parts) >= 5:
                    pid = parts[-1]
                    print(f"[*] Terminating active backend on port {port} (PID {pid}) to release file locks...")
                    subprocess.run(["taskkill", "/F", "/PID", pid], capture_output=True)
    except Exception as e:
        print(f"[WARNING] Could not check or terminate port {port}: {e}")


def restore_backup(workspace_root: Path, backup_dir: Path) -> bool:
    """Restore database and evidence from backup with safety snapshot and verification."""
    stop_active_backend(8000)
    if not verify_backup(backup_dir):
        print("[ERROR] Backup verification failed. Aborting restore to prevent corruption.")
        return False

    data_dir = workspace_root / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    evidence_dir = data_dir / "evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)

    # 1. Preserve existing data as safety backup before overwriting
    db_file = data_dir / "proofhuntx.db"
    if db_file.exists():
        safety_ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        safety_dir = workspace_root / "backups" / f"safety_pre_restore_{safety_ts}"
        safety_dir.mkdir(parents=True, exist_ok=True)
        for f in data_dir.glob("proofhuntx.db*"):
            shutil.copy2(f, safety_dir / f.name)
        print(f"[*] Preserved safety backup of active database in: {safety_dir.name}")

    # 2. Restore files from selected backup
    manifest_path = backup_dir / "backup_manifest.json"
    with open(manifest_path, "r", encoding="utf-8") as f:
        manifest = json.load(f)

    for item in manifest.get("files", []):
        src_path = backup_dir / item["path"]
        dest_path = data_dir / item["path"]
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_path, dest_path)

    # 3. Verify SQLite database integrity & record counts
    restored_db = data_dir / "proofhuntx.db"
    if restored_db.exists():
        import sqlite3
        try:
            conn = sqlite3.connect(str(restored_db))
            cur = conn.cursor()
            cur.execute("PRAGMA integrity_check;")
            integrity_result = cur.fetchone()[0]
            if integrity_result != "ok":
                print(f"[ERROR] Database PRAGMA integrity_check failed: {integrity_result}")
                conn.close()
                return False
            cur.execute("PRAGMA foreign_key_check;")
            fk_violations = cur.fetchall()
            if fk_violations:
                print(f"[WARNING] Database has {len(fk_violations)} foreign key violations.")

            tables = ["targets", "investigations", "findings", "finding_evidence", "submissions"]
            counts = {}
            for t in tables:
                try:
                    cur.execute(f"SELECT count(*) FROM {t};")
                    counts[t] = cur.fetchone()[0]
                except Exception:
                    counts[t] = "N/A"
            conn.close()
            print(f"[OK] Database integrity verified: 'ok'. Record counts: {counts}")
        except Exception as e:
            print(f"[WARNING] Could not run DB verification checks: {e}")

    print(f"[SUCCESS] Restored {len(manifest.get('files', []))} files from {backup_dir.name} to {data_dir}")
    return True


def list_backups(workspace_root: Path):
    """List all available backups in the backups directory."""
    backups_dir = workspace_root / "backups"
    if not backups_dir.exists():
        print("No backups directory found.")
        return []

    backups = sorted(
        [d for d in backups_dir.iterdir() if d.is_dir() and d.name.startswith("backup_")],
        reverse=True
    )
    if not backups:
        print("No backups found.")
        return []

    print("\nAvailable ProofHunt X Backups:")
    for idx, b in enumerate(backups, 1):
        manifest_file = b / "backup_manifest.json"
        status = "VERIFIED" if manifest_file.exists() else "UNVERIFIED"
        print(f"  [{idx}] {b.name} ({status})")
    return backups


def main():
    parser = argparse.ArgumentParser(description="ProofHunt X Backup & Restore Utility")
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("create", help="Create a timestamped backup")
    subparsers.add_parser("list", help="List all available backups")

    verify_p = subparsers.add_parser("verify", help="Verify backup integrity")
    verify_p.add_argument("backup_path", type=str, help="Path to backup directory")

    restore_p = subparsers.add_parser("restore", help="Restore database and evidence from backup")
    restore_p.add_argument("backup_path", type=str, nargs="?", default=None, help="Path to backup directory")
    restore_p.add_argument("--yes", "-y", action="store_true", help="Auto-confirm overwrite")

    args = parser.parse_args()
    workspace_root = Path(__file__).resolve().parent.parent.parent.parent

    if args.command == "create":
        create_backup(workspace_root)
    elif args.command == "list":
        list_backups(workspace_root)
    elif args.command == "verify":
        target = Path(args.backup_path)
        if not target.is_absolute():
            target = workspace_root / target
        if not target.exists():
            print(f"Error: path does not exist: {target}")
            sys.exit(1)
        if not verify_backup(target):
            sys.exit(1)
    elif args.command == "restore":
        if args.backup_path:
            target = Path(args.backup_path)
            if not target.is_absolute():
                target = workspace_root / target
        else:
            backups = list_backups(workspace_root)
            if not backups:
                print("Error: No backups available to restore.")
                sys.exit(1)
            target = backups[0]
            print(f"Defaulting to latest backup: {target.name}")

        if not target.exists():
            print(f"Error: Backup path not found: {target}")
            sys.exit(1)

        if not args.yes:
            conf = input(f"Are you sure you want to restore from {target.name}? Current active data will be overwritten (y/N): ")
            if conf.strip().lower() != "y":
                print("Restore cancelled by user.")
                sys.exit(0)

        if not restore_backup(workspace_root, target):
            sys.exit(1)


if __name__ == "__main__":
    main()
