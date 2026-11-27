"""kolapact-verify: checks the signed records a KolaPact records officer exports, offline.

    kolapact-verify entries FOLDER --platform-key HEX --admin-key HEX [--admin-key HEX ...]
                            [--resealed] [--json]
    kolapact-verify record FILE --key HEX --purpose PURPOSE
"""

import argparse
import json
import sys
from pathlib import Path

from . import canonical, records


def entries(args) -> int:
    folder = Path(args.folder)
    files = sorted(folder.glob("*.entry.json"))
    if not files:
        print(f"no .entry.json files in {folder}", file=sys.stderr)
        return 2
    results = []
    for path in files:
        order = path.name[: -len(".entry.json")]
        result = records.Result(order)
        try:
            entry = canonical.loads(path.read_bytes())
        except (ValueError, canonical.NotCanonical) as e:
            result.failed = "not-canonical"
            result.notes.append(str(e))
            results.append(result)
            continue
        result.failed = records.check_entry(entry, args.admin_key, args.platform_key)
        copy = path.with_name(f"{order}.copy.json")
        if result.failed is None and copy.exists():
            result.copy = records.check_copy(entry, copy.read_bytes())
            if result.copy == "differs" and args.resealed:
                result.copy = "sealed again"
        results.append(result)

    if args.json:
        print(json.dumps([{"order": r.order, "passed": r.passed, "failed": r.failed, "copy": r.copy, "notes": r.notes}
                          for r in results], indent=2))
    else:
        for r in results:
            state = "ok" if r.passed else f"FAILED {r.failed or 'copy-digest'}"
            copy = f"  copy {r.copy}" if r.copy else ""
            print(f"{r.order}  {state}{copy}")
        failed = sum(not r.passed for r in results)
        print(f"{len(results) - failed} of {len(results)} entries passed")
    return 0 if all(r.passed for r in results) else 1


def record(args) -> int:
    try:
        signed = canonical.loads(Path(args.file).read_bytes())
    except (ValueError, canonical.NotCanonical) as e:
        print(f"FAILED not-canonical: {e}")
        return 1
    if records.verify(args.key, args.purpose, signed):
        print(f"ok: signed by {args.key} for {args.purpose}")
        return 0
    print(f"FAILED: not signed by {args.key} for {args.purpose}")
    return 1


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="kolapact-verify", description="Check KolaPact's signed records offline.")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("entries", help="check every exported entry in a folder")
    p.add_argument("folder")
    p.add_argument("--platform-key", required=True, help="KolaPact's public key, as your devices pin it (hex)")
    p.add_argument("--admin-key", action="append", required=True,
                   help="a public key of your organisation's admins (hex), once for each")
    p.add_argument("--resealed", action="store_true",
                   help="copies were sealed again to a new records key, so they won't match their receipts")
    p.add_argument("--json", action="store_true", help="print the results as JSON")
    p.set_defaults(run=entries)

    p = sub.add_parser("record", help="check one signed record against a key and a purpose")
    p.add_argument("file")
    p.add_argument("--key", required=True, help="the public key that should have signed it (hex)")
    p.add_argument("--purpose", required=True, help="such as receipt, delivery, order or seat")
    p.set_defaults(run=record)

    args = parser.parse_args(argv)
    return args.run(args)


if __name__ == "__main__":
    sys.exit(main())
