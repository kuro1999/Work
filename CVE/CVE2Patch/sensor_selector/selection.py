"""Associazione conservativa delle evidenze CVE alle capacita' di Falco.

Il dataset e' gia' selezionato a monte: ogni CVE ricevuta produce una riga.
La descrizione NVD e' contesto; non determina autonomamente una syscall.
"""
from __future__ import annotations

import re

from .falco_capabilities import (
    BEHAVIOR_LABELS, CATALOG_EVENTS, capability_label, document_mapping,
    rule_capabilities,
)
from .presentation import matrix_row

BEHAVIOR_PATTERNS = {
    "command_execution": [
        r"\bcommand injection\b", r"\bremote command execution\b",
        r"\bos commands?\b", r"\bshell commands?\b",
        r"\bexecut(?:e|ion of) (?:arbitrary )?(?:system |os |shell )?commands?\b",
        r"\bcommand execution\b", r"\brun (?:arbitrary |system |shell )?commands?\b",
    ],
    "file_write": [
        r"\barbitrary file upload\b", r"\barbitrary file write\b",
        r"\bfile upload vulnerabilit", r"\bupload (?:an? |a malicious |arbitrary )?file\b",
        r"\bwrite arbitrary files?\b", r"\bfile creation\b",
        r"\boverwrite (?:the |an? )?(?:host |target |system )?(?:binary|file|executable)\b",
    ],
    "file_access": [
        r"\bpath traversal\b", r"\bdirectory traversal\b",
        r"\bread arbitrary files?\b", r"\barbitrary file read\b",
        r"\blocal file inclusion\b", r"\bfile disclosure\b",
    ],
    "privilege_escalation": [
        r"\bprivilege escalation\b", r"\bescalat(?:e|ion|ing) (?:\w+ )?privileges\b",
        r"\bgain root (?:privileges|access)\b", r"\bobtain root access\b",
    ],
    "authentication_bypass": [
        r"\bauthentication bypass\b", r"\bbypass (?:the )?authentication\b",
        r"\bunauthorized access\b",
    ],
    "code_execution_generic": [
        r"\barbitrary code execution\b", r"\bremote code execution\b",
        r"\bexecute arbitrary code\b", r"\bexecution of arbitrary code\b",
    ],
}


COMPILED = {k: [re.compile(p, re.I) for p in values] for k, values in BEHAVIOR_PATTERNS.items()}

def evidence_from_description(description):
    return [label for label, patterns in COMPILED.items()
            if any(pattern.search(description or "") for pattern in patterns)]


def select_cve(row, rules, readmes, pocs=()):
    """Combina proposte documentali senza confonderle con eventi osservati.

    candidato: almeno una proposta motivata e nessuna proposta dubbia.
    da_verificare: associazione debole, parziale o solo descrizione.
    evidenza_insufficiente: nessuna associazione documentale utilizzabile.
    """
    behaviors, capabilities, events, fields, sources, notes = [], [], [], [], [], []
    has_candidate = False
    needs_review = False

    def remember_source(label, url):
        if label and url:
            sources.append((label, url))

    def add_mapping(behavior):
        keys, suggested_events, suggested_fields = document_mapping(behavior)
        if not keys:
            return False
        behaviors.append(BEHAVIOR_LABELS.get(behavior, behavior))
        capabilities.extend(capability_label(key) for key in keys)
        events.extend(suggested_events)
        fields.extend(suggested_fields)
        return True

    # 1. Regole gia' associate alla CVE nel dataset.
    for rule in rules:
        status = rule["status"]
        if status not in ("parsed", "partial"):
            if rule.get("note"):
                remember_source(rule["source"], rule["url"])
                notes.append(rule["source"] + ": " + rule["note"])
            continue

        remember_source(rule["source"], rule["url"])
        rule_events = rule["events"]
        rule_fields = rule["fields"]
        known = [event for event in rule_events if event in CATALOG_EVENTS]
        unknown = [event for event in rule_events if event not in CATALOG_EVENTS]
        keys = rule_capabilities(known, rule_fields)
        if keys:
            labels = [capability_label(key) for key in keys]
            behaviors.extend(BEHAVIOR_LABELS.get(key, capability_label(key)) for key in keys)
            capabilities.extend(labels)
            events.extend(known)
            fields.extend(rule_fields)
        # I nomi non classificati possono essere eventi reali o liste esterne.
        # Non li promuoviamo nel catalogo senza revisione.
        if unknown:
            notes.append("Tipi evento/liste non classificati: " + ", ".join(unknown))
        if keys and rule_fields and status == "parsed" and not unknown:
            has_candidate = True
        else:
            needs_review = True
        if rule.get("note"):
            notes.append(rule["note"])

    # 2. README gia' referenziati, usati solo come fonte di comportamento.
    # Il parser non effettua alcuna selezione delle CVE in base ai README.
    readme_notes = {
        "no_attack_section": "Sezione di riproduzione non riconosciuta.",
        "identity_mismatch": "Documento riferito a un'altra CVE.",
        "identity_unverified": "Identita' della CVE non verificata nel documento.",
        "excluded_multi_cve_chain": "Evidenza da catena multi-CVE non utilizzata.",
        "no_concrete_host_observable": "Nessun pattern host esplicito riconosciuto nel README.",
    }
    for readme in readmes:
        status = readme["status"]
        if status != "observable_documented":
            remember_source(readme["source"], readme["url"])
            detail = readme.get("note") or readme_notes.get(status, status)
            notes.append("Vulhub: " + detail)
            continue
        remember_source(readme["source"], readme["url"])
        headings = list(dict.fromkeys(item.get("heading", "") for item in readme["evidence"]
                                      if item.get("heading")))
        if headings:
            notes.append("Vulhub, sezione: " + ", ".join(headings))
        for behavior in readme["behaviors"]:
            if not add_mapping(behavior):
                continue
            if behavior == "file_access":
                needs_review = True
                paths = list(dict.fromkeys(item.get("matched_path", "") for item in readme["evidence"]
                                           if item.get("matched_path")))
                suffix = " (" + ", ".join(paths) + ")" if paths else ""
                notes.append("Percorso nel documento" + suffix + ": verificare apertura dal bersaglio.")
            elif behavior == "process_execution":
                has_candidate = True
                notes.append("API di esecuzione nel README: verificare il processo bersaglio e la syscall.")

    # 3. Analisi statica facoltativa dei PoC: indizi, mai prova runtime.
    for poc in pocs:
        label = "PoC " + poc.get("fonte_poc", "")
        state = poc.get("stato_estrazione")
        if state == "evidenza_payload" and add_mapping(poc.get("comportamento", "")):
            remember_source(label, poc.get("url", ""))
            needs_review = True
            notes.append("PoC: verificare che il payload raggiunga il servizio vulnerabile.")
        elif state in ("indizio_non_sufficiente", "escluso_catena_multi_cve", "non_disponibile"):
            remember_source(label, poc.get("url", ""))
            if poc.get("nota"):
                notes.append(label + ": " + poc["nota"])
            if state == "indizio_non_sufficiente":
                needs_review = True

    # 4. La sola descrizione consente di indicare un comportamento generico.
    if not behaviors:
        description_behaviors = evidence_from_description(row.get("description", ""))
        if description_behaviors:
            remember_source("NVD", "https://nvd.nist.gov/vuln/detail/" + row["cve_id"])
            behaviors.extend(BEHAVIOR_LABELS.get(key, key) for key in description_behaviors)
            needs_review = True
            notes.append("Descrizione NVD: non sufficiente per associare una syscall.")
    if not sources:
        remember_source("NVD", "https://nvd.nist.gov/vuln/detail/" + row["cve_id"])

    if needs_review:
        status = "da_verificare"
    elif has_candidate:
        status = "candidato"
    else:
        status = "evidenza_insufficiente"
        notes.append("Nessuna associazione documentale motivata alle capacita' Falco.")
    if events:
        notes.append("Eventi e campi candidati, non osservati; verificare versione e configurazione Falco.")

    return matrix_row(
        row["cve_id"], behaviors=behaviors, capabilities=capabilities,
        events=events, fields=fields, sources=sources,
        status=status, notes=notes,
    )
