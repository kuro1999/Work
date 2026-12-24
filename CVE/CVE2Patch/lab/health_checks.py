"""Non-invasive application readiness and version probes, local lab only."""
import http.client
import json
import re
import socket
import time
from urllib.parse import urljoin, urlsplit

if __package__:
    from .launcher_support import LabError
else:  # Existing standalone Lab scripts.
    from launcher_support import LabError

# Reviewed read-only commands. Profiles can select a probe, not supply arbitrary commands.
VERSION_PROBES = {
    "rocketchat": ("logs", "rocketchat"),
    "teamcity": ("logs", "web"),
    "joomla": ('exec', 'web', 'php', '-r', 'echo (string) simplexml_load_file("/var/www/html/administrator/manifests/files/joomla.xml")->version, PHP_EOL;'),
    "superset": ("exec", "web", "python", "-c",
                 "from importlib.metadata import version; print(version('apache-superset'))"),
    "airflow": ("exec", "airflow-webserver", "airflow", "version"),
    "flink": ("exec", "flink", "/opt/flink/bin/flink", "--version"),
    "rails": ("exec", "web", "rails", "--version"),
    "vite": ("logs", "web"),
    "httpd": ("exec", "apache", "httpd", "-v"),
    "webmin": ("exec", "web", "cat", "/usr/share/webmin/version"),
    "langflow": ("exec", "web", "uv", "run", "--offline", "--no-sync", "python", "-c",
                 "from importlib.metadata import version; print(version('langflow'))"),
    "next": ("exec", "web", "node", "-p", "require('next/package.json').version"),
    "react": ("exec", "web", "node", "-p", "require('react/package.json').version"),
    "opensmtpd": ("logs", "smtpd"),
    "tomcat": ("exec", "tomcat", "catalina.sh", "version"),
    "imagemagick": ("exec", "web", "convert", "-version"),
    "inetutils": ("exec", "telnetd", "/usr/libexec/telnetd", "--version"),
    "redis": ("exec", "redis", "redis-server", "--version"),
    "metabase": ("logs", "web"),
    "activemq": ("logs", "activemq"),
    "geoserver": ("exec", "web", "find", "/mnt/geoserver", "-type", "f", "-name", "gs-main-*.jar"),
    "erlang": ("exec", "sshd", "erl", "-noshell", "-eval",
               '{ok,V}=file:read_file(filename:join([code:root_dir(),"releases",erlang:system_info(otp_release),"OTP_VERSION"])), io:format("~s",[V]), halt().'),
    "log4j": ("exec", "solr", "find", "/opt/solr/server", "-type", "f", "-name", "log4j-core-*.jar"),
    "ghostscript": ("exec", "web", "gs", "--version"),
}


def local_http(port, path, read_json=False):
    """No proxy, redirect following, user-supplied host or external request."""
    if type(port) is not int or not 1 <= port <= 65535 or not path.startswith("/") or path.startswith("//"):
        raise LabError("Invalid local HTTP profile.")
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        client.request("GET", path)
        response = client.getresponse()
        payload = None
        if read_json:
            body = response.read(65537)
            if len(body) > 65536:
                raise ValueError("JSON health response exceeds limit")
            payload = json.loads(body)
        return response.status, response.getheader("Location"), payload
    finally:
        client.close()


def local_socket(port, protocol):
    if type(port) is not int or not 1 <= port <= 65535:
        raise LabError("Invalid local TCP profile.")
    with socket.create_connection(("127.0.0.1", port), timeout=5) as conn:
        if protocol == "tcp":
            return "reachable"
        if protocol == "redis_ping":
            conn.sendall(b"PING\r\n")
        data = bytearray()
        # Socket reads can be fragmented; allow a bounded reply.
        while len(data) < 512:
            chunk = conn.recv(512 - len(data))
            if not chunk:
                break
            data.extend(chunk)
            if protocol == "telnet":
                if len(data) >= 3:
                    break
            elif b"\n" in data:
                break
        if protocol == "telnet":
            if len(data) < 3 or data[0] != 255 or data[1] not in (251, 252, 253, 254):
                raise ValueError("Expected initial Telnet negotiation")
            return bytes(data).hex()
        return bytes(data).decode("ascii", errors="replace").splitlines()[0] if data else ""


def validate_profiles(rows, profiles, blocks):
    expected = set(rows)
    if set(profiles) & set(blocks) or set(profiles) | set(blocks) != expected:
        raise LabError("Manifest must have exactly one health profile or documented block per CVE.")
    for key, block in blocks.items():
        if block.get("state") not in {"blocked_architecture", "blocked_nested_virtualization"} or not block.get("reason"):
            raise LabError(f"{key}: invalid documented block.")
    for key, profile in profiles.items():
        if not profile.get("readiness") or not 1 <= profile.get("attempts", 12) <= 60:
            raise LabError(f"{key}: invalid readiness profile.")
        for check in profile["readiness"]:
            if check.get("kind") not in ("http", "tcp", "banner", "redis_ping", "telnet"):
                raise LabError(f"{key}: unsupported probe.")
            if type(check.get("port")) is not int or not 1 <= check["port"] <= 65535:
                raise LabError(f"{key}: invalid port.")
            if check["kind"] == "http" and (not check.get("path", "").startswith("/") or
                    check["path"].startswith("//") or type(check.get("status")) is not int or
                    not 100 <= check["status"] <= 599):
                raise LabError(f"{key}: invalid HTTP profile.")
            if check["kind"] == "banner" and not check.get("pattern"):
                raise LabError(f"{key}: missing banner pattern.")
            if check.get("pattern"):
                re.compile(check["pattern"])
        for check in profile.get("versions", []):
            if check.get("probe") not in VERSION_PROBES or not check.get("expected"):
                raise LabError(f"{key}: invalid version probe.")
            if re.compile(check["pattern"]).groups != 1:
                raise LabError(f"{key}: version pattern must capture one group.")
        if not profile.get("versions") and not any(c.get("json_fields", {}).get("version")
                                                   for c in profile["readiness"]):
            raise LabError(f"{key}: no version evidence configured.")


def validate_bindings(profile, config):
    """Ensure every health port is published on loopback by the managed project."""
    services = config["services"]
    ports = {int(p["published"]) for service in services.values()
             for p in service.get("ports", [])
             if p.get("host_ip") == "127.0.0.1" and p.get("protocol", "tcp") == "tcp"
             and str(p.get("published", "")).isdigit()}
    for check in profile["readiness"]:
        if check["port"] not in ports:
            raise LabError(f"Health port {check['port']} is not published by this project on IPv4 loopback.")
    for check in profile.get("versions", []):
        if VERSION_PROBES[check["probe"]][1] not in services:
            raise LabError(f"Health probe {check['probe']} refers to a missing service.")


def readiness(check):
    kind, port = check["kind"], check["port"]
    result = {"kind": kind, "port": port}
    if kind == "http":
        fields = check.get("json_fields")
        status, location, payload = local_http(port, check["path"], bool(fields))
        if status != check["status"]:
            raise ValueError(f"HTTP {status}, expected {check['status']}")
        result.update(status=status, path=check["path"])
        if fields:
            if not isinstance(payload, dict) or any(payload.get(k) != v for k, v in fields.items()):
                raise ValueError("Unexpected JSON health response")
            result["fields"] = {k: payload[k] for k in fields}
        if check.get("redirect_path") or check.get("redirect_prefix"):
            target = urlsplit(urljoin(f"http://127.0.0.1:{port}{check['path']}", location or ""))
            if not location or target.scheme != "http" or target.hostname != "127.0.0.1" or target.port != port:
                raise ValueError("Expected local redirect")
            if check.get("redirect_path") and target.path != check["redirect_path"]:
                raise ValueError(f"Unexpected redirect path: {target.path}")
            if check.get("redirect_prefix") and not target.path.startswith(check["redirect_prefix"]):
                raise ValueError(f"Unexpected redirect path: {target.path}")
            result["location"] = location
    else:
        observed = local_socket(port, "tcp" if kind == "tcp" else kind)
        if kind == "banner" and not re.search(check["pattern"], observed):
            raise ValueError(f"Unexpected banner: {observed}")
        if kind == "redis_ping" and observed != "+PONG":
            raise ValueError(f"Unexpected PING reply: {observed}")
        result["response"] = observed
    return result


def version_probe(check, compose_call):
    probe = check["probe"]
    command = VERSION_PROBES[probe]
    opts = {"capture": True, "timeout": 20, "merge_stderr": True, "noninteractive": True}
    if command[0] == "logs":
        output = compose_call("logs", "--no-color", "--tail", "1000", command[1], **opts)
    else:
        output = compose_call("exec", "-T", "--interactive=false", *command[1:], **opts)
    matches = re.findall(check["pattern"], output, flags=re.MULTILINE)
    if not matches or set(matches) != {check["expected"]}:
        raise ValueError(f"{probe}: expected {check['expected']}, observed {matches or 'no match'}")
    return {"kind": "version", "probe": probe, "observed": matches[-1]}


def check_health(profile, compose_call, attempts=None, delay=2):
    if profile is None:
        return {"state": "not_configured"}
    attempts = profile.get("attempts", 12) if attempts is None else attempts
    errors = []
    observed = []
    for attempt in range(1, attempts + 1):
        try:
            observed = [readiness(c) for c in profile["readiness"]]
            print(f"[health] readiness OK ({attempt}/{attempts})", flush=True)
            break
        except (OSError, ValueError, http.client.HTTPException) as exc:
            errors.append(str(exc))
            print(f"[health] attempt {attempt}/{attempts}: {exc}", flush=True)
            if attempt < attempts:
                time.sleep(delay)
    else:
        return {"state": "failed", "stage": "readiness", "attempts": attempts, "errors": errors}
    for check in profile.get("versions", []):
        try:
            result = version_probe(check, compose_call)
            observed.append(result)
            print(f"[health] {result['probe']}: {result['observed']}", flush=True)
        except (OSError, ValueError, LabError) as exc:
            return {"state": "failed", "stage": "version", "attempts": attempt,
                    "checks": observed, "error": str(exc), "retry_errors": errors}
    return {"state": "ok", "attempts": attempt, "checks": observed, "retry_errors": errors}
