#!/usr/bin/env python3
"""One-way migration from the legacy cvstore `data/*` files to security_gateway.

Run it while cvstore/cvproxyd are stopped. The old files are never deleted;
archive them after the new backend has been verified.

    python3 migrate_old_data.py --data-root /var/lib/cvstore           # dry run
    python3 migrate_old_data.py --data-root /var/lib/cvstore --apply   # import

Run it as the dedicated vault uid, or chown `<data-root>/vault` afterwards.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from security_gateway.vault import Config, Record, Value, Vault

from sgvaultd import SCHEMA


def name_is_importable(name: str) -> bool:
    if not name or name.startswith("_"):
        return False
    if "/" in name or "\\" in name or name in (".", ".."):
        return False
    if len(name.encode("utf-8")) > 128:
        return False
    if not all(0x20 <= ord(char) <= 0x7E for char in name):
        return False
    return True


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--data-root", required=True)
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args(argv)

    root = Path(args.data_root)
    legacy = root / "data"
    if not legacy.is_dir():
        print("no legacy data/; nothing to migrate")
        return 0

    if not args.apply:
        # A dry run must not create the target vault directory.
        for entry in sorted(os.scandir(legacy), key=lambda item: item.name):
            if not name_is_importable(entry.name):
                print(f"skip {entry.name!r}", file=sys.stderr)
                continue
            if not entry.is_file(follow_symlinks=False):
                continue
            size = entry.stat(follow_symlinks=False).st_size
            print(f"would import data/{entry.name} ({size} bytes)")
        print("dry run: pass --apply to write")
        return 0

    vault = Vault.open(
        Config(data_dir=str(root / "vault"), rotation_period=0.0),
        SCHEMA,
    )
    vault.db.execute("PRAGMA synchronous=FULL")

    imported = 0
    skipped = 0
    try:
        for entry in sorted(os.scandir(legacy), key=lambda item: item.name):
            if not name_is_importable(entry.name):
                print(f"skip {entry.name!r}", file=sys.stderr)
                skipped += 1
                continue
            if not entry.is_file(follow_symlinks=False):
                skipped += 1
                continue

            content = Path(entry.path).read_bytes()
            record = Record(id=f"data/{entry.name}")
            record.set("blob", Value.new_bytes(content))
            vault.put(record)
            if vault.get(f"data/{entry.name}").get_bytes("blob") != content:
                raise SystemExit(f"read-back mismatch for data/{entry.name}")
            imported += 1
    finally:
        vault.close()

    print(json.dumps({"imported": imported, "skipped": skipped}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
