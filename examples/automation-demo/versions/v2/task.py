# Synthetic demo: write a report for a valid test-only request.
import json
import re
import sys
from pathlib import Path

data = json.load(sys.stdin)
request_id = data.get("request_id")
quantity = data.get("quantity")
if not isinstance(request_id, str) or not re.fullmatch(r"TEST-[0-9]{3}", request_id):
    raise ValueError("Invalid synthetic request id")
if type(quantity) is not int or quantity < 0:
    raise ValueError("Invalid quantity")
out = Path("reports")
out.mkdir(exist_ok=True)
report = {"request_id": request_id, "quantity": quantity, "status": "processed"}
(out / (request_id + ".json")).write_text(json.dumps(report) + "\n", encoding="utf-8")
