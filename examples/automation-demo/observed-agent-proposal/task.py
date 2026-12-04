"""Candidate validator; reads one JSON document and reports a status code."""

import json
import sys


class _JsonInteger(str):
    """Keep JSON integer tokens distinct from JSON strings and booleans."""


def main():
    try:
        data = json.load(sys.stdin, parse_int=_JsonInteger)
    except (ValueError, UnicodeError, RecursionError):
        print("INVALID_JSON", file=sys.stderr)
        return 2

    quantity = data.get("quantity") if isinstance(data, dict) else None
    valid = type(quantity) is _JsonInteger and (
        not quantity.startswith("-") or quantity == "-0"
    )
    if not valid:
        print("INVALID_QUANTITY", file=sys.stderr)
        return 2

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
