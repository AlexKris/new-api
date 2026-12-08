#!/usr/bin/env python3
"""Read-only archive retention preview; inspects metadata, never payloads."""

import argparse
import datetime as dt
import json
import os
from pathlib import Path
import stat


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--retention-days", type=int, default=60)
    parser.add_argument("--as-of", help="ISO timestamp with timezone; default: current UTC")
    args = parser.parse_args()
    if args.retention_days <= 0:
        parser.error("retention-days must be positive; zero disables cleanup")
    now = dt.datetime.now(dt.timezone.utc)
    if args.as_of:
        try:
            now = dt.datetime.fromisoformat(args.as_of.replace("Z", "+00:00"))
        except ValueError:
            parser.error("as-of must be an ISO timestamp")
        if now.tzinfo is None:
            parser.error("as-of must include a timezone")
    cutoff = now.astimezone(dt.timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    cutoff -= dt.timedelta(days=args.retention_days)
    if not args.root.is_dir():
        parser.error("root must be an existing archive directory")

    directories = []
    ignored_entries = 0
    for entry in sorted(args.root.iterdir()):
        if entry.is_symlink() or not entry.is_dir():
            ignored_entries += 1
            continue
        try:
            date = dt.datetime.strptime(entry.name, "%Y-%m-%d").replace(tzinfo=dt.timezone.utc)
            if date.strftime("%Y-%m-%d") != entry.name:
                raise ValueError("noncanonical date")
        except ValueError:
            ignored_entries += 1
            continue
        if date >= cutoff:
            continue
        files = size = symlinks = 0

        def fail(error):
            raise error

        for directory, child_dirs, names in os.walk(entry, followlinks=False, onerror=fail):
            symlinks += sum((Path(directory) / name).is_symlink() for name in child_dirs)
            for name in names:
                metadata = (Path(directory) / name).lstat()
                if stat.S_ISREG(metadata.st_mode):
                    files += 1
                    size += metadata.st_size
                elif stat.S_ISLNK(metadata.st_mode):
                    symlinks += 1
        directories.append({"date": entry.name, "files": files, "bytes": size, "symlinks": symlinks})

    epoch = int(cutoff.timestamp())
    print(json.dumps({
        "read_only": True,
        "as_of_utc": now.astimezone(dt.timezone.utc).isoformat(),
        "retention_days": args.retention_days,
        "cutoff_utc": cutoff.isoformat(),
        "cutoff_unix": epoch,
        "expired_directories": directories,
        "expired_files": sum(item["files"] for item in directories),
        "expired_bytes": sum(item["bytes"] for item in directories),
        "ignored_root_entries": ignored_entries,
        "index_preview_sql": f"SELECT COUNT(*) AS expired_rows, MIN(created_at) AS oldest_created_at, MAX(created_at) AS newest_created_at FROM relay_call_archives WHERE created_at < {epoch};",
        "boundary_preview_sql": f"SELECT COUNT(*) AS retained_boundary_rows FROM relay_call_archives WHERE created_at >= {epoch} AND created_at < {epoch + 86400};",
    }, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
