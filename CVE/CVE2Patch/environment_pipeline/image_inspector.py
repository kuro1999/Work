"""Operator-only collection of bounded, static evidence from an approved local demo image.

The agent never calls this module with daemon access. A stopped inspection
container is created only for explicitly preauthorized file reads; it is never
started. The resulting private bundle can be disclosed progressively offline.
"""
import argparse
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import selectors
import subprocess
import tarfile
import time

if __name__ == "__main__" and not __package__:
    from _script import script_package
    __package__ = script_package()

from .demo_policy import DEMO_PIN, reviewed_demo_images, DIGEST, parse_image, validate_settings
from .artifacts import digest, json_bytes, small_regular, unique_json, write_new

SCHEMA = "technical_image_evidence_v1"
KINDS = ("inspect_users", "inspect_entrypoint")
ACCOUNT = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}\Z")
IDENTITY = re.compile(r"[1-9][0-9]{0,9}:(?:0|[1-9][0-9]{0,9})\Z")
ENTRY_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}\Z")
ENTRY_DIRS = ("/usr/local/bin", "/usr/bin", "/bin")
MAX_FILE = 16 * 1024
MAX_OUTPUT = 128 * 1024


def bounded_call(prefix, *args, limit=MAX_OUTPUT, timeout=30):
    """Fixed argv, time and output bounds; never a shell or agent-supplied argv."""
    env = {k: os.environ[k] for k in ("HOME", "LANG", "LC_ALL") if k in os.environ}
    env["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    with subprocess.Popen([*prefix, *args], env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as child:
        try:
            deadline = time.monotonic() + timeout
            output = bytearray()
            with selectors.DefaultSelector() as selector:
                selector.register(child.stdout, selectors.EVENT_READ)
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or not selector.select(remaining):
                        raise ValueError("Inspection timed out.")
                    chunk = os.read(child.stdout.fileno(), min(8192, limit + 1 - len(output)))
                    if not chunk:
                        break
                    output.extend(chunk)
                    if len(output) > limit:
                        raise ValueError("Inspection output exceeded the limit.")
            if child.wait(timeout=max(0.01, deadline - time.monotonic())) != 0:
                raise ValueError("Fixed Docker inspection command failed.")
            return bytes(output)
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()


def valid_text(value, limit=1024):
    return (isinstance(value, str) and len(value) <= limit
            and all(c.isprintable() or c in "\n\r\t" for c in value))


def text_list(value, limit=32):
    return isinstance(value, list) and len(value) <= limit and all(valid_text(x) for x in value)


def metadata_from_inspect(raw, image):
    repo, _, _ = parse_image(image)
    item = unique_json(raw)
    if not isinstance(item, list) or len(item) != 1 or not isinstance(item[0], dict):
        raise ValueError("Expected one inspected image.")
    item = item[0]
    cfg = item.get("Config")
    if not isinstance(cfg, dict):
        raise ValueError("Missing image configuration.")
    for key in ("Volumes", "ExposedPorts"):
        # Docker may omit optional empty image-config maps instead of null.
        if cfg.get(key) is not None and not isinstance(cfg[key], dict):
            raise ValueError("Invalid image metadata.")
    refs = []
    for ref in item.get("RepoDigests") or []:
        try:
            r, d, _ = parse_image(ref, pinned=True)
        except ValueError:
            continue
        if r == repo:
            refs.append(r + "@" + d)
    metadata = {
        "image": image, "image_id": item.get("Id"), "repo_digests": sorted(set(refs)),
        "os": item.get("Os"), "architecture": item.get("Architecture"),
        "user": cfg.get("User", ""), "volumes": sorted(cfg.get("Volumes") or {}),
        "exposed_ports": sorted(cfg.get("ExposedPorts") or {}),
        "working_dir": cfg.get("WorkingDir", ""), "entrypoint": cfg.get("Entrypoint") or [],
        "cmd": cfg.get("Cmd") or [],
    }
    validate_metadata(metadata)
    return metadata


def validate_metadata(m):
    keys = {"image", "image_id", "repo_digests", "os", "architecture", "user", "volumes",
            "exposed_ports", "working_dir", "entrypoint", "cmd"}
    if not isinstance(m, dict) or set(m) != keys:
        raise ValueError("Invalid metadata schema.")
    repo, version, pinned = parse_image(m["image"])
    if (not isinstance(m["image_id"], str) or not DIGEST.fullmatch(m["image_id"])
            or m["os"] != "linux" or not valid_text(m["architecture"], 64)
            or not m["architecture"]
            or not valid_text(m["user"], 128) or not valid_text(m["working_dir"])
            or not all(text_list(m[k]) for k in ("volumes", "exposed_ports", "entrypoint", "cmd", "repo_digests"))
            or not m["repo_digests"]):
        raise ValueError("Incomplete Linux image metadata.")
    if any(parse_image(ref, pinned=True)[0] != repo for ref in m["repo_digests"]):
        raise ValueError("Image digest repository mismatch.")
    if pinned and repo + "@" + version not in m["repo_digests"]:
        raise ValueError("Pinned image digest not attested by local metadata.")


def regular_tar_file(raw, expected):
    """Read exactly one bounded regular archive member, without extraction."""
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        members = archive.getmembers()
        if (len(members) != 1 or not members[0].isreg() or members[0].size > MAX_FILE
                or PurePosixPath(members[0].name).name != expected
                or members[0].name.startswith("/") or ".." in PurePosixPath(members[0].name).parts):
            raise ValueError("Unexpected inspection archive.")
        data = archive.extractfile(members[0]).read(MAX_FILE + 1)
    if len(data) > MAX_FILE:
        raise ValueError("Inspection file too large.")
    text = data.decode("utf-8")
    if not valid_text(text, MAX_FILE):
        raise ValueError("Inspection file is not bounded plain text.")
    return text


def account_records(passwd, group):
    gids = set()
    for line in group.splitlines():
        p = line.split(":")
        if len(p) == 4 and p[2].isascii() and p[2].isdigit():
            gids.add(int(p[2]))
    users = []
    for line in passwd.splitlines():
        p = line.split(":")
        if len(p) == 7 and ACCOUNT.fullmatch(p[0]) and all(x.isascii() and x.isdigit() for x in p[2:4]):
            uid, gid = map(int, p[2:4])
            if 0 < uid < 2**31 and 0 <= gid < 2**31 and gid in gids:
                users.append({"name": p[0], "user": f"{uid}:{gid}"})
    if len(users) > 128 or len({u["name"] for u in users}) != len(users):
        raise ValueError("Unsupported account list.")
    return users


def entrypoint_paths(m):
    if not m["entrypoint"]:
        return []
    value = m["entrypoint"][0]
    # Only a single filename directly under /, taken from Config.Entrypoint.
    if value.startswith("/") and ENTRY_NAME.fullmatch(value[1:]):
        return [value]
    for directory in ENTRY_DIRS:
        if value.startswith(directory + "/") and ENTRY_NAME.fullmatch(value[len(directory)+1:]):
            return [value]
    if ENTRY_NAME.fullmatch(value):
        return [d + "/" + value for d in ENTRY_DIRS]
    return []


def collect(image, allowed, approved_account, allow_writable, call, *, allow_root_group=False, settings=None):
    """call is operator-side fixed Docker CLI transport; no shell or file paths from agent."""
    parse_image(image)
    allowed = set(allowed)
    if not allowed <= set(KINDS) or (approved_account and "inspect_users" not in allowed):
        raise ValueError("User approval requires preauthorized account inspection.")
    if allow_writable and not approved_account:
        raise ValueError("Writable-rootfs approval requires an approved non-root account.")
    m = metadata_from_inspect(call("image", "inspect", image), image)
    evidence = {}
    if settings is not None:
        validate_settings(settings, m["volumes"])
    elif allowed and m["volumes"]:
        raise ValueError("Image declares implicit volumes; no inspection container will be created.")
    if allowed:
        container = call("create", "--pull", "never", "--network", "none", "--read-only",
                         "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
                         "--entrypoint", "/bin/false", m["image_id"]).decode().strip()
        if not re.fullmatch(r"[0-9a-f]{64}", container):
            raise ValueError("Unexpected inspection container identifier; operator cleanup required.")
        def read_file(path):
            return regular_tar_file(call("cp", container + ":" + path, "-"), PurePosixPath(path).name)
        try:
            if "inspect_users" in allowed:
                evidence["inspect_users"] = {"users": account_records(read_file("/etc/passwd"),
                                                                       read_file("/etc/group"))}
            if "inspect_entrypoint" in allowed:
                for path in entrypoint_paths(m):
                    try:
                        script = read_file(path)
                    except (ValueError, UnicodeError, tarfile.TarError):
                        continue
                    if script.startswith("#!"):
                        evidence["inspect_entrypoint"] = {"path": path, "text": script,
                                                           "sha256": digest(script.encode())}
                        break
        finally:
            call("rm", "--volumes", container)
    users = evidence.get("inspect_users", {}).get("users", [])
    approved = [u["user"] for u in users if u["name"] == approved_account]
    if approved_account and len(approved) != 1:
        raise ValueError("The specifically approved non-root account was not verified.")
    bundle = {"schema": SCHEMA, "metadata": m, "allowed": sorted(allowed), "evidence": evidence,
              "approved_user": approved[0] if approved else None, "allow_writable_rootfs": allow_writable}
    if type(allow_root_group) is not bool:
        raise ValueError("Invalid group approval.")
    if allow_root_group:
        bundle.update(schema="technical_image_evidence_v2", allow_root_group=True)
    if settings is not None:
        bundle.update(schema="technical_image_evidence_v3", project_settings=settings,
                      allow_root_group=allow_root_group)
    validate_bundle(bundle)
    return bundle


def validate_bundle(b):
    if not isinstance(b, dict):
        raise ValueError("Expected an evidence object.")
    fields = {"schema", "metadata", "allowed", "evidence", "approved_user", "allow_writable_rootfs"}
    group_approved = b.get("schema") == "technical_image_evidence_v2"
    if b.get("schema") == "technical_image_evidence_v3":
        fields.update({"project_settings", "allow_root_group"})
        group_approved = b.get("allow_root_group")
        if type(group_approved) is not bool or not isinstance(b.get("project_settings"), dict):
            raise ValueError("Missing explicit project settings.")
    elif group_approved:
        fields.add("allow_root_group")
        if b.get("allow_root_group") is not True:
            raise ValueError("Missing explicit root group approval.")
    elif b.get("schema") != SCHEMA:
        raise ValueError("Unknown evidence schema.")
    if (set(b) != fields or not isinstance(b["allowed"], list)
            or not all(isinstance(k, str) and k in KINDS for k in b["allowed"])
            or len(set(b["allowed"])) != len(b["allowed"]) or not isinstance(b["evidence"], dict)
            or not set(b["evidence"]) <= set(b["allowed"])
            or type(b["allow_writable_rootfs"]) is not bool):
        raise ValueError("Invalid operator evidence bundle.")
    validate_metadata(b["metadata"])
    if "project_settings" in b:
        validate_settings(b["project_settings"], b["metadata"]["volumes"])
        if b["approved_user"] is None:
            raise ValueError("Project settings require a verified account.")
    evidence = b["evidence"]
    users = []
    if "inspect_users" in evidence:
        record = evidence["inspect_users"]
        if not isinstance(record, dict) or set(record) != {"users"} or not isinstance(record["users"], list):
            raise ValueError("Invalid account evidence.")
        users = record["users"]
        if len(users) > 128 or any(not isinstance(u, dict) or set(u) != {"name", "user"}
            or not isinstance(u["name"], str) or not ACCOUNT.fullmatch(u["name"])
            or not isinstance(u["user"], str) or not IDENTITY.fullmatch(u["user"])
            or any(int(v) >= 2**31 for v in u["user"].split(":")) for u in users):
            raise ValueError("Invalid account evidence.")
    if "inspect_entrypoint" in evidence:
        record = evidence["inspect_entrypoint"]
        if (not isinstance(record, dict) or set(record) != {"path", "text", "sha256"}
                or record["path"] not in entrypoint_paths(b["metadata"])
                or not valid_text(record["text"], MAX_FILE) or not record["text"].startswith("#!")
                or digest(record["text"].encode()) != record["sha256"]):
            raise ValueError("Invalid entrypoint evidence.")
    user = b["approved_user"]
    if user is not None and (not isinstance(user, str) or not IDENTITY.fullmatch(user)
                             or user not in {u["user"] for u in users}):
        raise ValueError("Approved user is not supported by account evidence.")
    if group_approved != (user is not None and user.endswith(":0")):
        raise ValueError("Root group approval must match the selected account exactly.")
    if b["allow_writable_rootfs"] and user is None:
        raise ValueError("Missing approved non-root account.")
    return b


def load_bundle(path, workspace):
    path = path.absolute()
    if path.resolve(strict=True) != path or path.is_relative_to(workspace.resolve(strict=True)):
        raise ValueError("Image evidence must be independently supplied outside the workspace.")
    raw = small_regular(path)
    return validate_bundle(unique_json(raw)), digest(raw)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--image", required=True)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--allow-evidence", choices=KINDS, action="append", default=[])
    p.add_argument("--approve-user", help="Independently approved account name; resolved from image files.")
    p.add_argument("--allow-writable-rootfs", action="store_true")
    p.add_argument("--allow-root-group", action="store_true",
                   help="Explicitly approve primary GID 0 for the selected non-root account.")
    p.add_argument("--project-settings", type=Path,
                   help="Operator JSON with public dependency coordinates and ephemeral data paths.")
    p.add_argument("--reviewed-maintained-pin", action="store_true",
                   help="Confirm independent review of this exact maintained demo digest for static inspection.")
    p.add_argument("--docker-sudo", action="store_true")
    args = p.parse_args(argv)
    if os.geteuid() == 0:
        p.error("Run as unprivileged operator; authorize only fixed Docker calls.")
    prefix = ["/usr/bin/docker", "--host", "unix:///var/run/docker.sock"]
    if args.docker_sudo:
        prefix = ["/usr/bin/sudo", "-n", "-H", "--", *prefix]
    try:
        out = args.output.absolute()
        if out.exists() or out.is_symlink() or out.parent.resolve(strict=True) != out.parent:
            raise ValueError("Output must be a new canonical operator file.")
        settings = None
        if args.project_settings:
            settings = unique_json(small_regular(args.project_settings))
            if not isinstance(settings, dict):
                raise ValueError("Expected project settings object.")
        if args.reviewed_maintained_pin and not DEMO_PIN.fullmatch(args.image):
            raise ValueError("Expected a canonical maintained demo digest.")
        with reviewed_demo_images([args.image] if args.reviewed_maintained_pin else []):
            bundle = collect(args.image, args.allow_evidence, args.approve_user,
                             args.allow_writable_rootfs, lambda *cmd: bounded_call(prefix, *cmd),
                             allow_root_group=args.allow_root_group, settings=settings)
        raw = json_bytes(bundle)
        if len(raw) > 65536:
            raise ValueError("Evidence bundle exceeds review size limit.")
        write_new(out, raw)
    except (OSError, ValueError, TypeError, KeyError, tarfile.TarError, subprocess.SubprocessError) as exc:
        p.exit(1, f"ERRORE ispezione: {exc}\n")
    print(json.dumps({"image": args.image, "image_id": bundle["metadata"]["image_id"],
                      "approved_user": bundle["approved_user"], "available_evidence": sorted(bundle["evidence"]),
                      "bundle_sha256": digest(raw), "deployment": "not_executed"}, indent=2))


if __name__ == "__main__":
    main()
