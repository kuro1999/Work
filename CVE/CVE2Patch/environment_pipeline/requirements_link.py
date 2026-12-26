"""Bind a supervised demo to checked offline requirements. No executable input."""
from .artifacts import canonical_file, digest, unique_json
from .demo_policy import catalog, PROJECT_ENV, public_coordinate
from .prepare_environment_input import GENERATED_REL, INPUT_REL
from .requirements import assess


def _read(workspace, product, release):
    root = workspace.absolute()
    generated = root / GENERATED_REL
    raw = canonical_file(generated / "requirements.json")
    report = canonical_file(generated.parent / "requirements_review.json")
    brief = canonical_file(root / INPUT_REL)
    caps, checksum = catalog()
    doc = unique_json(raw)
    expected = assess(doc, caps["capabilities"])
    expected.update(workspace=str(root), product=product, release=release,
                    input_sha256=digest(brief), requirements_sha256=digest(raw),
                    catalog_sha256=checksum)
    if unique_json(report) != expected:
        raise ValueError("Requirements review, product, release, catalog or operator checksum mismatch.")
    blocked = [f for f in expected["findings"] if f["level"] in ("unsupported", "forbidden")
               and f["code"] != "image_outside_runtime_contract"]
    for name, spec in doc["services"].items():
        for key in spec["configuration"]:
            if key not in PROJECT_ENV and not public_coordinate(key):
                blocked.append({"service": name, "code": "configuration_not_supported", "resource": key})
    return doc, blocked, {"requirements.json": raw, "requirements_review.json": report,
                 "requirements_input.txt": brief}


def checklist(workspace, product, release):
    doc, blocked, files = _read(workspace, product, release)
    return {"state": "unsupported" if blocked else "operator_evidence_required",
            "requirements_sha256": digest(files["requirements.json"]),
            "primary": doc["primary"], "services": list(doc["services"]),
            "missing_evidence": doc["missing_evidence"], "blockers": blocked,
            "execution_authorized": False, "deployment": "not_executed"}


def load_review(workspace, confirmed, product, release):
    doc, blocked, files = _read(workspace, product, release)
    if confirmed != digest(files["requirements.json"]):
        raise ValueError("Requirements checksum mismatch.")
    if blocked:
        raise ValueError("Requirements outside demo policy: " + str(blocked))
    return doc, files


def bind(doc, names, bundles, hashes):
    """Use operator selections only. Never infer approval from agent-proposed images."""
    services = doc["services"]
    if (not names or names[0] != doc["primary"] or len(names) != len(bundles)
            or len(set(names)) != len(names) or set(names) != set(services)):
        raise ValueError("Bind each required service once, primary first, in evidence order.")
    result = {}
    for name, item, checksum in zip(names, bundles, hashes):
        spec = services[name]
        settings = item.get("project_settings", {})
        env = settings.get("environment", {})
        missing = set(spec["configuration"]) - set(env) - set(PROJECT_ENV)
        if missing:
            raise ValueError(f"{name}: configuration outside reviewed evidence: {sorted(missing)}")
        if any(v not in spec["depends_on"] for k, v in env.items() if k.endswith("_HOST")):
            raise ValueError(f"{name}: reviewed host is not a direct dependency.")
        if "writable_rootfs" in spec["capabilities"] and not item["allow_writable_rootfs"]:
            raise ValueError(f"{name}: missing writable root approval.")
        if "project_volume" in spec["capabilities"] and settings and not settings["volumes"]:
            raise ValueError(f"{name}: required volume not approved.")
        result[name] = {"image": item["metadata"]["image"], "bundle_sha256": checksum,
                        "depends_on": sorted(spec["depends_on"]),
                        "configuration": sorted(spec["configuration"]),
                        "capabilities": sorted(spec["capabilities"])}
    return {"primary": doc["primary"], "services": result}


def matches(config, link):
    if not link:
        return True
    services = config["services"]
    if set(services) != set(link["services"]):
        return False
    for name, spec in link["services"].items():
        actual = services[name]
        if (actual["image"] != spec["image"] or sorted(actual.get("depends_on", [])) != spec["depends_on"]
                or bool(actual.get("ports")) != (name == link["primary"])
                or not set(spec["configuration"]) <= set(actual.get("environment", {}))):
            return False
        flags = {"project_volume": bool(actual.get("volumes")), "temporary_storage": bool(actual.get("tmpfs")),
                 "application_configuration": bool(actual.get("environment")),
                 "readonly_rootfs": actual["read_only"], "writable_rootfs": not actual["read_only"],
                 "dependent_service": bool(actual.get("depends_on")), "loopback_tcp": bool(actual.get("ports"))}
        if any(not flags.get(k, True) for k in spec["capabilities"]):
            return False
    return True
