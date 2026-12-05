import json
import socket
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Tuple, Dict, Any

from app.config import AppConfig
from app.policy import evaluate_policy_gate

START_TIME = time.time()


def handle_get_route(path: str, config: AppConfig) -> Tuple[int, Dict[str, Any]]:
    now_iso = datetime.now(timezone.utc).isoformat()
    uptime_sec = round(time.time() - START_TIME, 2)

    if path == "/health":
        return 200, {
            "status": "healthy",
            "service": config.app_name,
            "version": config.app_version,
            "uptime_seconds": uptime_sec,
            "timestamp_utc": now_iso,
        }

    if path == "/api/v1/status":
        return 200, {
            "service": config.app_name,
            "environment": config.app_env,
            "version": config.app_version,
            "hostname": socket.gethostname(),
            "policy_thresholds": {
                "max_critical_vulns": config.max_critical_vulns,
                "max_high_vulns": config.max_high_vulns,
            },
            "timestamp_utc": now_iso,
        }

    return 404, {
        "error": "not_found",
        "message": f"Route '{path}' not found. Available: GET /health, GET /api/v1/status, POST /api/v1/gate",
        "timestamp_utc": now_iso,
    }


def handle_post_gate(body_bytes: bytes, config: AppConfig) -> Tuple[int, Dict[str, Any]]:
    try:
        payload = json.loads(body_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return 400, {"error": "invalid_json", "message": str(exc)}

    verdict = evaluate_policy_gate(
        payload,
        max_critical=config.max_critical_vulns,
        max_high=config.max_high_vulns,
    )
    status_code = 200 if verdict["passed"] else 422
    return status_code, verdict


class ReleaseGateHandler(BaseHTTPRequestHandler):
    config = AppConfig.from_env()

    def _send_json(self, status_code: int, payload: Dict[str, Any]) -> None:
        encoded = (json.dumps(payload, indent=2) + chr(10)).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def do_GET(self) -> None:
        clean_path = self.path.split("?", 1)[0]
        code, payload = handle_get_route(clean_path, self.config)
        self._send_json(code, payload)

    def do_POST(self) -> None:
        clean_path = self.path.split("?", 1)[0]
        if clean_path != "/api/v1/gate":
            self._send_json(404, {"error": "not_found", "message": "Only POST /api/v1/gate is supported"})
            return
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if length > 0 else b"{}"
        code, payload = handle_post_gate(body, self.config)
        self._send_json(code, payload)

    def log_message(self, fmt: str, *args: Any) -> None:
        print(json.dumps({"client": self.client_address[0], "method": self.command, "path": self.path, "msg": fmt % args}))


def run_server() -> None:
    cfg = AppConfig.from_env()
    server = HTTPServer(("0.0.0.0", cfg.port), ReleaseGateHandler)
    print(f"Listening on 0.0.0.0:{cfg.port} ({cfg.app_name} v{cfg.app_version})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    run_server()
