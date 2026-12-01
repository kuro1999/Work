"""Associazione conservativa delle evidenze CVE alle capacita' di Falco.

Il dataset e' gia' selezionato a monte: ogni CVE ricevuta produce una riga.
La descrizione NVD e' contesto; non determina autonomamente una syscall.
"""
from __future__ import annotations

import re

from .falco_capabilities import (
    BEHAVIOR_LABELS, EVENTS, METADATA, SYSTEM_EVENTS, capability_label,
    document_mapping, event_default, event_families, field_documented,
)
from .presentation import Observation, matrix_row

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

    candidato: proposta documentale motivata, non conferma sperimentale.
    da_verificare: associazione debole, parziale o solo descrizione.
    evidenza_insufficiente: nessuna associazione documentale utilizzabile.
    """
    behaviors, observations, sources, notes = [], [], [], []
    has_candidate = False
    needs_review = False

    def remember_source(label, url):
        if label and url:
            sources.append((label, url))

    def event_notes(events):
        generic = [event for event in events if EVENTS[event]["generic"]]
        nondefault = [event for event in events if not event_default(event)]
        traces = [event for event in events if EVENTS[event]["kind"] == "tracepoint"]
        if generic:
            notes.append("Eventi generici (soli identificativi syscall): " + ", ".join(generic))
        if nondefault:
            notes.append("Raccolta non predefinita per almeno una variante: " + ", ".join(nondefault))
        if traces:
            notes.append("Tracepoint: " + ", ".join(traces) + "; verificare disponibilita' effettiva.")

    def add_mapping(behavior, source):
        mapping = document_mapping(behavior)
        if mapping is None:
            return False
        key, suggested_events, suggested_fields = mapping
        known = tuple(event for event in suggested_events if event in SYSTEM_EVENTS)
        if not known:
            return False
        label = capability_label(key)
        behaviors.append(BEHAVIOR_LABELS.get(behavior, behavior))
        observations.append(Observation(
            source=source,
            event_capabilities={event: (label,) for event in known},
            fields=tuple(field for field in suggested_fields
                         if field_documented(field, known)),
            basis="hypothesis",
        ))
        event_notes(known)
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
        references = rule.get("references") or [("evt", event) for event in rule_events]
        # Tracepoint ammessi da evt.type, non da syscall.type.
        recognized = {
            event for selector, event in references
            if event in SYSTEM_EVENTS
            and not (selector == "syscall" and EVENTS[event]["kind"] != "syscall")
        }
        known = tuple(sorted(recognized))
        unresolved = sorted(set(rule_events) - recognized)
        invalid_refs = sorted({selector + ".type:" + event for selector, event in references
                               if event not in SYSTEM_EVENTS
                               or (selector == "syscall" and EVENTS[event]["kind"] != "syscall")})
        if invalid_refs:
            notes.append("Riferimenti evento non risolti o fuori sorgente: " + ", ".join(invalid_refs))
            needs_review = True

        documented_fields = tuple(field for field in rule_fields if field_documented(field, known))
        unresolved_fields = sorted(set(rule_fields) - set(documented_fields))
        if unresolved_fields:
            notes.append("Campi/argomenti non risolti o fuori inventario attivo: " + ", ".join(unresolved_fields))
            needs_review = True

        event_capabilities = {}
        for event in known:
            # La regola puo' contenere rami diversi. Non associare i suoi
            # campi a tutte le famiglie e non interpretare flag o negazioni.
            scoped_fields = ()
            if len(known) == 1 and not invalid_refs:
                # Gli indizi di apertura sono ammessi solo se il confronto
                # e' esplicitamente positivo. I buffer richiedono un
                # argomento dati documentato nell'evento.
                scoped_fields = tuple(rule.get("positive_open_flags", ())) + tuple(
                    field for field in documented_fields if field in {"evt.buffer", "evt.buflen"})
            keys = event_families(event, scoped_fields)
            labels = tuple(capability_label(key) for key in keys)
            event_capabilities[event] = labels
            for key, label in zip(keys, labels):
                if key != "unclassified":
                    behaviors.append(BEHAVIOR_LABELS.get(key, label))
            if keys == ("unclassified",):
                notes.append(event + ": presente nell'inventario, tassonomia non assegnata.")
        if known or documented_fields:
            observations.append(Observation(
                source=rule["source"],
                event_capabilities=event_capabilities,
                fields=documented_fields,
                basis="rule",
                single_event=(len(known) == 1 and not invalid_refs
                              and status == "parsed"),
            ))
        if len(known) > 1 and documented_fields:
            notes.append("Campi della regola con piu' eventi: ambito per ramo non risolto.")
        if known:
            event_notes(known)
        only_generic = bool(known) and all(EVENTS[event]["generic"] for event in known)
        if only_generic:
            notes.append("Solo syscall generiche: associazione da verificare per telemetria limitata.")
        if (known and documented_fields and status == "parsed" and not unresolved
                and not invalid_refs and not unresolved_fields and not only_generic):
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
            if not add_mapping(behavior, readme["source"]):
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
        if state == "evidenza_payload" and add_mapping(poc.get("comportamento", ""), label):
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
            if not has_candidate:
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
    if any(observation.event_capabilities for observation in observations):
        notes.append("Candidati documentali, non osservati; inventario Falco "
                     + METADATA["falco_docs_version"] + ", schema "
                     + METADATA["event_schema_version"] + ". Verificare driver e configurazione.")

    return matrix_row(
        row["cve_id"], behaviors=behaviors, observations=observations,
        sources=sources, status=status, notes=notes,
    )
