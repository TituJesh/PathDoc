"""Private subprocess protocol: one validated probe per process."""

import json
import sys

from .models import Request
from .probes import run_probe


def main():
    try:
        payload = json.load(sys.stdin)
        result = run_probe(payload["category"], Request.model_validate(payload["request"]))
        json.dump(result, sys.stdout, separators=(",", ":"))
    except Exception:
        # Never echo untrusted inputs, exception strings or credentials.
        json.dump({"status": "UNKNOWN", "error_category": "worker_error", "observed": {}, "explanation": "The diagnostic worker failed unexpectedly."}, sys.stdout)


if __name__ == "__main__":
    main()
