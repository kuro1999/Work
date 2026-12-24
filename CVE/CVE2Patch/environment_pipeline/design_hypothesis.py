"""Versioned design hypothesis: declarations, never execution authorizations."""
import hashlib
import json
from pathlib import Path

try:
    from .compose_review import small_regular, unique_json
    from .demo_policy import finding, PROJECT_CAPABILITIES
except ImportError:
    from compose_review import small_regular, unique_json
    from demo_policy import finding, PROJECT_CAPABILITIES

CATALOG = Path(__file__).with_name("capabilities_catalog.json")
FIELDS = {"schema_version", "state", "evidence_refs", "assumptions",
          "runtime_uncertainties", "expected_readiness", "required_resources", "runtime_validation"}
REFS = {"image_metadata", "inspect_users", "inspect_entrypoint", "prior_runtime"}


def catalog():
    raw = small_regular(CATALOG)
    data = unique_json(raw)
    if (not isinstance(data, dict) or set(data) != {"schema_version", "catalog_id", "capabilities"}
            or type(data["schema_version"]) is not int or data["schema_version"] != 1
            or data["catalog_id"] != "maintained_demo_capabilities_v1"
            or not isinstance(data["capabilities"], dict)
            or any(v not in ("evidence_bound", "allowed", "operator_approved", "legacy_exact",
                              "not_supported", "forbidden") for v in data["capabilities"].values())):
        raise ValueError("Invalid trusted capabilities catalog.")
    return data, hashlib.sha256(raw).hexdigest()


def string_list(value):
    return (isinstance(value, list) and len(value) <= 16
            and all(isinstance(v, str) and 1 <= len(v) <= 500
                    and all(c.isprintable() or c in "\n\t" for c in v) for v in value))


def validate_hypothesis(path, refs, bundle, *, project=None):
    """Return bounded findings and the hash of the exact reviewed declaration."""
    if project is not None:
        import re
        allowed_refs = {r for r in refs if re.fullmatch(r"[a-f0-9]{64}_inspect_(users|entrypoint)", r)}
    else:
        allowed_refs = set()
    if not set(refs) <= REFS | allowed_refs or "image_metadata" not in refs:
        raise ValueError("Invalid trusted evidence context.")
    data_catalog, catalog_hash = catalog()
    try:
        if path.resolve(strict=True) != path:
            raise ValueError("Noncanonical hypothesis.")
        raw = small_regular(path)
    except (OSError, ValueError):
        return [finding("hypothesis_missing", "Provide a bounded canonical design_hypothesis.json; no runtime claim.", retryable=True)], None, catalog_hash
    h = hashlib.sha256(raw).hexdigest()
    try:
        d = unique_json(raw)
        if (not isinstance(d, dict) or set(d) != FIELDS
                or type(d["schema_version"]) is not int or d["schema_version"] != 1
                or d["state"] != "candidate_ready" or d["runtime_validation"] != "not_executed"
                or any(not string_list(d[k]) for k in FIELDS - {"schema_version", "state", "runtime_validation"})):
            raise ValueError("Invalid hypothesis.")
    except (ValueError, TypeError, RecursionError):
        return [finding("hypothesis_invalid", "Use the hypothesis schema and mark runtime not_executed.", retryable=True)], h, catalog_hash
    findings = []
    if ("image_metadata" not in d["evidence_refs"] or not set(d["evidence_refs"]) <= set(refs)
            or len(set(d["evidence_refs"])) != len(d["evidence_refs"])):
        findings.append(finding("hypothesis_evidence", "Reference only the evidence actually published by the orchestrator.", retryable=True))
    capabilities = data_catalog["capabilities"]
    if project is not None:
        capabilities = {**capabilities, **PROJECT_CAPABILITIES}
        required = project
        if not required <= set(d["required_resources"]):
            findings.append(finding("hypothesis_resources", "Declare all project resources.", retryable=True))
    for resource in sorted(set(d["required_resources"])):
        category = capabilities.get(resource)
        if category == "forbidden":
            findings.append(finding("hypothesis_forbidden_resource", "A declared resource is forbidden.", forbidden=True))
        elif category is None or category == "not_supported":
            findings.append(finding("hypothesis_resource_not_supported", "A declared resource requires independent catalog/policy extension."))
        elif category == "operator_approved" and (resource != "writable_rootfs" or not bundle["allow_writable_rootfs"]):
            findings.append(finding("hypothesis_resource_not_approved", "A declared conditional resource lacks independent approval."))
        elif category == "legacy_exact":
            # Never grant a new generic capability from this catalog. Legacy
            # profile remains independently enforced by the existing policy.
            pass
    return findings, h, catalog_hash


def hypothesis_prompt(*, project=False):
    capabilities, _ = catalog()
    if project:
        capabilities["capabilities"].update(PROJECT_CAPABILITIES)
    example = {"schema_version": 1, "state": "candidate_ready", "evidence_refs": ["image_metadata"],
               "assumptions": [], "runtime_uncertainties": [], "expected_readiness": [],
               "required_resources": [], "runtime_validation": "not_executed"}
    return (
        "\nPROTOCOLLO IPOTESI: un candidato è un'ipotesi da verificare, non una prova di funzionamento. "
        "Se i vincoli strutturali accertati sono rispettati, GENERA un candidato prudente anche quando "
        "la compatibilità a runtime è ignota (es. scritture, dipendenze predefinite, avvio). "
        "Dichiara le incertezze; il setup indipendente verificherà l'ipotesi DOPO approvazione. "
        "Non dichiarare una compatibilità operativa non dimostrata e non rimuovere protezioni. "
        "Fermati se manca una informazione indispensabile per rispettare la policy o se conosci una "
        "incompatibilità vera; chiedi evidenze consentite quando necessarie. "
        "Se proponi Compose, salva anche CVE/CVE2Patch/environment_pipeline/generated/design_hypothesis.json (stessa directory del Compose), "
        "prima della richiesta plugin, con queste esatte chiavi: " + json.dumps(example) +
        ". Liste di stringhe brevi, descrittive e non eseguibili. Riferimenti: image_metadata, "
        "solo approfondimenti effettivamente pubblicati (inspect_users, inspect_entrypoint), "
        "prior_runtime solo se fornito. expected_readiness è proposta, non un health profile autorizzato. "
        "Catalogo dichiarativo di risorse: " + json.dumps(capabilities["capabilities"]) +
        ". Il catalogo non autorizza nulla oltre alla policy condivisa. Se una risorsa necessaria "
        "non è supportata/approvata, non aggirare il limite. Nessun deployment dall'agente."
    )
