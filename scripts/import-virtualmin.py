#!/usr/bin/env python3
"""Import a Virtualmin domain backup from the command line.

  sudo /opt/mrmpanel/panel/.venv/bin/python /opt/mrmpanel/scripts/import-virtualmin.py \\
      /path/to/example.com.tar.gz [--check] [--user EXISTING]
"""

import argparse
import json
import os
import sys
from pathlib import Path

os.environ.setdefault("MRMPANEL_DATA", "/var/lib/mrmpanel")
os.environ.setdefault("MRMPANEL_FEATURES", "/var/lib/mrmpanel/features.json")
os.environ.setdefault("MRMPANEL_STACKS", "/opt/mrmpanel/stacks")
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "panel"))

from app.services import virtualmin_import  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("archive", type=Path)
    ap.add_argument("--check", action="store_true", help="only show what is in the backup")
    ap.add_argument("--user", default="", help="add to this hosting user instead of a new one")
    ap.add_argument("--dns", action="store_true", help="copy DNS records, changing the old address")
    ap.add_argument("--old-ip", default="", help="another address of the old server to replace")
    args = ap.parse_args()
    if args.check:
        info = virtualmin_import.public_report(virtualmin_import.inspect(args.archive))
        print(json.dumps(info, indent=2))
        return
    if os.geteuid() != 0:
        sys.exit("Run as root")
    result = virtualmin_import.run_import(
        args.archive, username=args.user,
        copy_dns=args.dns, old_ip=args.old_ip,
        progress=lambda msg, pct=None: print(f"  {msg}", flush=True),
    )
    print(f"\n{result['domain']} imported for user {result['username']} ({result['stack']})")
    if result["panel_password"]:
        print(f"Panel password (shown once): {result['panel_password']}")
    for line in result["report"]:
        print(f" - {line}")


if __name__ == "__main__":
    main()
