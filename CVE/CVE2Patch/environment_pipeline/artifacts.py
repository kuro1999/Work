"""Bounded file reads, strict JSON and exclusive writes shared by offline workflows."""
import hashlib
import json
import os


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def json_bytes(value):
    return (json.dumps(value, indent=2, ensure_ascii=True) + "\n").encode()


def write_new(path, raw):
    if path.parent.resolve(strict=True) != path.parent or path.resolve() != path:
        raise ValueError("Evidence destination must be canonical.")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)


def small_regular(path):
    if not path.is_file() or path.is_symlink() or path.stat().st_size > 65536:
        raise ValueError("Expected a regular non-symlink file up to 64 KiB.")
    data = path.read_bytes()
    if not data or len(data) > 65536:
        raise ValueError("File length outside the review limit.")
    return data


def unique_json(raw):
    def pairs(items):
        value = {}
        for key, item in items:
            if key in value:
                raise ValueError("Duplicate JSON key.")
            value[key] = item
        return value

    return json.loads(raw, object_pairs_hook=pairs)


def canonical_file(path):
    if path.resolve(strict=True) != path:
        raise ValueError("Noncanonical iteration artifact.")
    return small_regular(path)


def exists(path):
    return path.exists() or path.is_symlink()
