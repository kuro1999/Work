"""Reusable synthetic image, transport and candidate fixtures."""
import io
import tarfile

from environment_pipeline import image_inspector as inspector

IMAGE = "docker.io/library/redis:example"
ID = "sha256:" + "b" * 64
PIN = "redis@sha256:" + "a" * 64
CANON_PIN = "docker.io/library/" + PIN
CID = "c" * 64
ENTRY = "#!/bin/sh\nexec redis-server\n"


def image_record(volumes=None):
    return {"Id": ID, "RepoDigests": [PIN], "Os": "linux", "Architecture": "amd64",
            "Config": {"User": "", "Volumes": volumes, "ExposedPorts": {"6379/tcp": {}},
                       "WorkingDir": "/data", "Entrypoint": ["docker-entrypoint.sh"],
                       "Cmd": ["redis-server"], "Env": ["DO_NOT_PUBLISH=secret"]}}


def archive(name, data, kind=tarfile.REGTYPE):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as tar:
        info = tarfile.TarInfo(name)
        info.type = kind
        if kind == tarfile.REGTYPE:
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        else:
            info.linkname = "/etc/shadow"
            tar.addfile(info)
    return out.getvalue()


class FakeInspector:
    def __init__(self):
        self.calls = []
        self.record = image_record()
        self.fail_users = False

    def __call__(self, *args):
        self.calls.append(args)
        if args[:2] == ("image", "inspect"):
            return inspector.json_bytes([self.record])
        if args[0] == "create":
            return CID.encode()
        if args[0] == "rm":
            return CID.encode()
        if args[0] == "cp":
            path = args[1].split(":", 1)[1]
            if path == "/etc/passwd":
                if self.fail_users:
                    raise ValueError("failed")
                return archive("passwd", b"root:x:0:0:root:/root:/bin/sh\nredis:x:999:999::/data:/bin/false\n")
            if path == "/etc/group":
                return archive("group", b"root:x:0:\nredis:x:999:\n")
            if path == "/usr/local/bin/docker-entrypoint.sh":
                return archive("docker-entrypoint.sh", ENTRY.encode())
        raise AssertionError(args)


def bundle():
    return inspector.collect(IMAGE, inspector.KINDS, "redis", False, FakeInspector())


def candidate(**changes):
    return {"services": {"cache": {"image": IMAGE, "ports": ["127.0.0.1:16379:6379"],
                                    "user": "999:999", "read_only": True, "cap_drop": ["ALL"],
                                    "security_opt": ["no-new-privileges:true"], **changes}}}
