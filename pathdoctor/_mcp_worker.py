"""Private one-shot worker: reuse existing engine and provider implementations."""

import json
import sys
import threading

from .models import Request


def dispatch(payload, should_cancel=None):
    operation = payload["operation"]
    args = payload.get("arguments", {})
    if should_cancel is not None and should_cancel():
        return {"ok": False, "error_code": "cancelled"}
    if operation == "inspect_local_environment":
        from .doctor import inspect_environment
        return {"ok": True, "data": inspect_environment(local_network=args.get("local_network", False))}
    if operation == "inspect_docker":
        from .docker_provider import docker_operation
        result = docker_operation("inspect", timeout=args["timeout"], container=args["container"])
        if result["status"] != "ok":
            return {"ok": False, "error_code": result.get("error_category", "docker_unavailable")}
        return {"ok": True, "data": result}
    if operation in ("inspect_aws_identity", "inspect_aws_network", "diagnose_ec2_rds"):
        from .aws_models import AWSRequest
        from .aws_provider import investigate_aws
        request = AWSRequest.model_validate(args["request"])
        return {"ok": True, "data": investigate_aws(request, should_cancel=should_cancel).model_dump(mode="json")}
    request = Request.model_validate(args["request"])
    if operation == "diagnose_connection":
        from .engine import diagnose
        return {"ok": True, "data": diagnose(request, should_cancel=should_cancel).model_dump(mode="json")}
    if operation in ("check_dns", "check_tcp", "check_tls", "check_http"):
        from .engine import run_check
        return {"ok": True, "data": run_check(operation.removeprefix("check_"), request).model_dump(mode="json")}
    if operation in ("diagnose_docker_connection", "diagnose_docker_web"):
        from .docker_provider import diagnose_container
        report = diagnose_container(args["container"], request, compare=args["compare"], should_cancel=should_cancel)
        return {"ok": True, "data": report.model_dump(mode="json")}
    return {"ok": False, "error_code": "unsupported_operation"}


def main():
    try:
        payload = json.loads(sys.stdin.readline())
        cancelled = threading.Event()
        def watch_stdin():
            try:
                sys.stdin.read()
            finally:
                cancelled.set()
        threading.Thread(target=watch_stdin, daemon=True).start()
        result = dispatch(payload, should_cancel=cancelled.is_set)
        output = json.dumps(result, ensure_ascii=True, allow_nan=False, separators=(",", ":"))
        if len(output.encode("utf-8")) > 131072:
            output = '{"ok":false,"error_code":"output_limit"}'
        sys.stdout.write(output)
    except Exception:
        # Never emit arguments, exception text, or diagnostic logs.
        sys.stdout.write('{"ok":false,"error_code":"worker_error"}')


if __name__ == "__main__":
    main()
