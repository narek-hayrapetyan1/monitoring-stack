import json
import os
import subprocess
import threading
import time
from datetime import datetime, timezone

import docker
from flask import Flask, jsonify
from prometheus_client import Gauge, start_http_server

WATCHER_PORT = int(os.getenv("WATCHER_PORT", "8090"))
METRICS_PORT = int(os.getenv("METRICS_PORT", "8086"))
SEVERITY = os.getenv("TRIVY_SEVERITY", "HIGH,CRITICAL")

app = Flask(__name__)
client = docker.DockerClient(base_url="unix://var/run/docker.sock")
scan_results = {}
lock = threading.Lock()

vulns = Gauge(
    "trivy_container_image_vulnerabilities",
    "Container image vulnerabilities found by Trivy",
    ["image", "severity"],
)
last_scan = Gauge(
    "trivy_container_image_last_scan_timestamp_seconds",
    "Unix timestamp of the last image scan",
    ["image"],
)
scan_success = Gauge(
    "trivy_container_image_scan_success",
    "Whether the last Trivy image scan succeeded, 1 yes, 0 no",
    ["image"],
)


def scan_image(image: str) -> None:
    started = int(time.time())
    command = [
        "trivy",
        "image",
        "--quiet",
        "--severity",
        SEVERITY,
        "--format",
        "json",
        image,
    ]
    try:
        completed = subprocess.run(command, capture_output=True, text=True, timeout=900)
        payload = json.loads(completed.stdout or "{}")
        counts = {"CRITICAL": 0, "HIGH": 0, "TOTAL": 0}
        for result in payload.get("Results", []):
            for vuln in result.get("Vulnerabilities", []) or []:
                sev = vuln.get("Severity", "UNKNOWN")
                if sev in counts:
                    counts[sev] += 1
                    counts["TOTAL"] += 1
        ok = completed.returncode in (0, 1)
        err = completed.stderr[-2000:] if completed.stderr else ""
    except Exception as exc:
        payload = {}
        counts = {"CRITICAL": 0, "HIGH": 0, "TOTAL": 0}
        ok = False
        err = str(exc)

    for severity, count in counts.items():
        vulns.labels(image=image, severity=severity).set(count)
    last_scan.labels(image=image).set(started)
    scan_success.labels(image=image).set(1 if ok else 0)

    with lock:
        scan_results[image] = {
            "image": image,
            "scanned_at": datetime.fromtimestamp(started, tz=timezone.utc).isoformat(),
            "success": ok,
            "severity_filter": SEVERITY,
            "counts": counts,
            "error": err,
            "raw_trivy": payload,
        }


def scan_existing_running_containers() -> None:
    for container in client.containers.list():
        image_tags = container.image.tags or [container.image.short_id]
        scan_image(image_tags[0])


def watch_docker_events() -> None:
    for event in client.events(decode=True, filters={"type": "container", "event": "start"}):
        attrs = event.get("Actor", {}).get("Attributes", {})
        image = attrs.get("image")
        if image:
            threading.Thread(target=scan_image, args=(image,), daemon=True).start()


@app.get("/health")
def health():
    return jsonify({"status": "ok"})


@app.get("/scans")
def scans():
    with lock:
        return jsonify(scan_results)


@app.get("/scans/<path:image>")
def scan_for_image(image):
    with lock:
        return jsonify(scan_results.get(image, {"error": "image not found"}))


if __name__ == "__main__":
    start_http_server(METRICS_PORT)
    threading.Thread(target=scan_existing_running_containers, daemon=True).start()
    threading.Thread(target=watch_docker_events, daemon=True).start()
    app.run(host="0.0.0.0", port=WATCHER_PORT)
