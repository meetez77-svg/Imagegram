#!/usr/bin/env python3
"""ImageGram operational backup helper.

Creates a consistent SQLite backup using Python's sqlite3 backup API and a
compressed archive of the uploads directory. Intended for cron, systemd timers,
or a hosting-platform scheduled job.

Examples:
    DATA_DIR=/data python backup_imagegram.py
    python backup_imagegram.py --data-dir /data --backup-dir /data/backups --retain-days 30
"""

from __future__ import annotations

import argparse
import os
import sqlite3
import tarfile
from datetime import datetime, timedelta, timezone
from pathlib import Path


def utc_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def backup_sqlite(source_db: Path, destination_db: Path) -> None:
    if not source_db.exists():
        raise FileNotFoundError(f"SQLite database not found: {source_db}")
    destination_db.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(source_db) as source, sqlite3.connect(destination_db) as destination:
        source.backup(destination)


def backup_uploads(uploads_dir: Path, destination_tar: Path) -> None:
    destination_tar.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(destination_tar, "w:gz") as archive:
        if uploads_dir.exists():
            archive.add(uploads_dir, arcname="uploads")
        else:
            # Keep the backup set structurally complete even before the first upload.
            placeholder = destination_tar.parent / ".uploads-empty"
            placeholder.write_text("uploads directory did not exist at backup time\n", encoding="utf-8")
            try:
                archive.add(placeholder, arcname="uploads/.empty")
            finally:
                placeholder.unlink(missing_ok=True)


def prune_old_backups(backup_dir: Path, retain_days: int) -> list[Path]:
    if retain_days <= 0 or not backup_dir.exists():
        return []
    cutoff = datetime.now(timezone.utc) - timedelta(days=retain_days)
    removed: list[Path] = []
    for path in backup_dir.iterdir():
        if not path.is_file():
            continue
        if not (path.name.startswith("imagegram-db-") or path.name.startswith("imagegram-uploads-")):
            continue
        modified_at = datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc)
        if modified_at < cutoff:
            path.unlink()
            removed.append(path)
    return removed


def main() -> int:
    default_data_dir = Path(os.environ.get("DATA_DIR", ".")).resolve()
    parser = argparse.ArgumentParser(description="Create ImageGram database and uploads backups.")
    parser.add_argument("--data-dir", default=str(default_data_dir), help="Persistent data directory. Default: DATA_DIR or current directory.")
    parser.add_argument("--database-path", default=os.environ.get("DATABASE_PATH", ""), help="SQLite database path. Default: <data-dir>/imagegram.db.")
    parser.add_argument("--uploads-dir", default=os.environ.get("UPLOAD_DIR", ""), help="Uploads directory. Default: <data-dir>/uploads.")
    parser.add_argument("--backup-dir", default="", help="Backup destination. Default: <data-dir>/backups.")
    parser.add_argument("--retain-days", type=int, default=int(os.environ.get("BACKUP_RETAIN_DAYS", "30")), help="Delete helper-created backups older than this many days. Use 0 to disable pruning.")
    args = parser.parse_args()

    data_dir = Path(args.data_dir).resolve()
    db_path = Path(args.database_path).resolve() if args.database_path else data_dir / "imagegram.db"
    uploads_dir = Path(args.uploads_dir).resolve() if args.uploads_dir else data_dir / "uploads"
    backup_dir = Path(args.backup_dir).resolve() if args.backup_dir else data_dir / "backups"
    stamp = utc_stamp()

    db_backup = backup_dir / f"imagegram-db-{stamp}.db"
    uploads_backup = backup_dir / f"imagegram-uploads-{stamp}.tar.gz"

    backup_sqlite(db_path, db_backup)
    backup_uploads(uploads_dir, uploads_backup)
    removed = prune_old_backups(backup_dir, args.retain_days)

    print(f"Database backup: {db_backup}")
    print(f"Uploads backup:  {uploads_backup}")
    if removed:
        print(f"Pruned old backups: {len(removed)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
