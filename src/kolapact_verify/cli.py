"""kolapact-verify: checks the signed records a KolaPact records officer exports.

    kolapact-verify entries FOLDER [--platform-key HEX] [--admin-key HEX ...] [--offline]
                            [--resealed] [--json]
    kolapact-verify record FILE --key HEX --purpose PURPOSE
"""

import argparse
import json
import sys
from pathlib import Path

from . import canonical, published, records


def keys_for(folder: Path, args):
    """The keys to check with: the ones given on the command line, or else the export's keys.json."""
    platform, admins, org = args.platform_key, args.admin_key or [], None
    path = folder / "keys.json"
    if path.exists() and (platform is None or not admins):
        saved = json.loads(path.read_text())
        platform = platform or saved.get("platform_key")
        admins = admins or saved.get("admin_keys", [])
        org = saved.get("org")
    return platform, admins, org


def platform_key_published(platform: str, offline: bool) -> tuple[bool, str]:
    """Whether the key is one KolaPact publishes. Only a key that's missing from the published list
    fails the run, since a check that couldn't be made says nothing either way."""
    if offline:
        return True, "not compared with the published platform keys (--offline)"
    try:
        keys = published.platform_keys()
    except published.Unavailable as e:
        return True, f"couldn't compare the platform key with the published ones: {e}"
    if platform.lower() in keys:
        return True, f"the platform key is one KolaPact publishes at {published.URL}"
    return False, f"the platform key isn't one KolaPact publishes at {published.URL}"


def entries(args) -> int:
    folder = Path(args.folder)
    files = sorted(folder.glob("*.entry.json"))
    if not files:
        print(f"no .entry.json files in {folder}", file=sys.stderr)
        return 2
    platform, admins, org = keys_for(folder, args)
    if not platform or not admins:
        print("no keys to check with: pass --platform-key and --admin-key, or keep the export's keys.json", file=sys.stderr)
        return 2
    key_ok, key_note = platform_key_published(platform, args.offline)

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
        result.failed = records.check_entry(entry, admins, platform)
        copy = path.with_name(f"{order}.copy.json")
        if result.failed is None and copy.exists():
            result.copy = records.check_copy(entry, copy.read_bytes())
            if result.copy == "differs" and args.resealed:
                result.copy = "sealed again"
        results.append(result)

    passed = key_ok and all(r.passed for r in results)
    if args.json:
        print(json.dumps({
            "org": org, "platform_key": platform, "platform_key_check": key_note, "passed": passed,
            "entries": [{"order": r.order, "passed": r.passed, "failed": r.failed, "copy": r.copy, "notes": r.notes}
                        for r in results],
        }, indent=2))
    else:
        who = f" for {org}" if org else ""
        print(f"checking{who} with platform key {platform}")
        print(("" if key_ok else "FAILED: ") + key_note)
        for r in results:
            state = "ok" if r.passed else f"FAILED {r.failed or 'copy-digest'}"
            copy = f"  copy {r.copy}" if r.copy else ""
            print(f"{r.order}  {state}{copy}")
        failed = sum(not r.passed for r in results)
        print(f"{len(results) - failed} of {len(results)} entries passed")
    return 0 if passed else 1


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
    parser = argparse.ArgumentParser(prog="kolapact-verify", description="Check KolaPact's signed records.")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("entries", help="check every exported entry in a folder")
    p.add_argument("folder")
    p.add_argument("--platform-key", help="KolaPact's public key (hex), in place of the one in keys.json")
    p.add_argument("--admin-key", action="append",
                   help="a public key of the organisation's admins (hex), in place of those in keys.json")
    p.add_argument("--offline", action="store_true",
                   help="don't compare the platform key with the ones KolaPact publishes")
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
