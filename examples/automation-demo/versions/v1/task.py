# Synthetic demo: old validator cannot handle a zero quantity.
import json
import sys

data = json.load(sys.stdin)
if data.get("quantity") == 0:
    print("TEST_ZERO_QUANTITY_UNSUPPORTED", file=sys.stderr)
    raise SystemExit(2)
raise SystemExit(0)
