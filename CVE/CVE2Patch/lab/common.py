"""Shared lab utilities."""

import json
import subprocess
if __package__:
    from .launcher_support import LabError
else:  # Existing standalone Lab scripts.
    from launcher_support import LabError


def run(*args, capture=False, check=True, timeout=None, merge_stderr=False, close_stdin=False):
    try:
        p = subprocess.run([str(a) for a in args], text=True,
                           stdout=subprocess.PIPE if capture else None,
                           stdin=subprocess.DEVNULL if close_stdin else None,
                           stderr=subprocess.STDOUT if merge_stderr else None,
                           check=check, timeout=timeout)
        return p.stdout if capture else p.returncode
    except subprocess.TimeoutExpired as e:
        raise LabError(f"Command timeout ({timeout}s): {' '.join(map(str, args))}", "command_timeout") from e
    except (OSError, subprocess.CalledProcessError) as e:
        detail = getattr(e, "stdout", None)
        suffix = f" | {detail[-1000:].strip()}" if detail else ""
        raise LabError(f"Command failed: {' '.join(map(str, args))}: {e}{suffix}", "command_failed") from e


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n")
    tmp.replace(path)
