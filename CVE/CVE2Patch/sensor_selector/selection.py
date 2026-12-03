"""Associazione conservativa delle evidenze CVE alle capacita' di Falco.

Il dataset e' gia' selezionato a monte: ogni CVE ricevuta produce una riga.
La descrizione NVD puo' motivare ipotesi deboli, mai confermare una syscall.
"""
from __future__ import annotations

import re

from .falco_capabilities import (
    BEHAVIOR_LABELS, EVENTS, METADATA, SYSTEM_EVENTS, capability_label,
    document_mapping, event_default, event_families, field_documented,
)
from .presentation import Observation, matrix_row
from .evidence import description_support

BEHAVIOR_PATTERNS = {
    "command_execution": [
        r"\bcommand injection\b", r"\bremote command execution\b",
        r"\b(?:os|operating system) commands?\b", r"\bshell commands?\b",
        r"\bexecut(?:e|ion of) (?:arbitrary )?(?:operating system |system |os |shell )?commands?\b",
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


# Solo conseguenze esplicite; vulnerabilita' generiche (RCE, traversal,
# privilege escalation, authentication bypass) non implicano di per se'
# execve, open o setuid. Le associazioni NVD rimangono ipotesi alternative.
NVD_OBSERVABLE_PATTERNS = {
    "command_execution": (
        r"\bcommand injection\b",
        r"\b(?:remote|arbitrary|os|operating system|shell) command execution\b",
        r"\bexecut(?:e|ion of) (?:arbitrary |system |os |operating system |shell )+commands?\b",
        r"\brun arbitrary (?:operating system |system |os |shell )?commands?\b",
    ),
    "file_access": (
        r"\barbitrary file (?:read|disclosure)\b",
        r"\bread (?:arbitrary|local|sensitive|any) files?\b",
        r"\bdisclos(?:e|ure of) (?:arbitrary|local|sensitive) files?\b",
        r"\bfile disclosure\b",
    ),
    "file_write": (
        r"\barbitrary file write\b",
        r"\bwrite (?:arbitrary|local|sensitive|any) files?\b",
        r"\boverwrite (?:arbitrary |the |an? )?(?:host |target |system )?(?:files?|binary|executable)\b",
    ),
}

# Riutilizzo esclusivamente eventi e campi dell'inventario v3. Non aggiungo
# famiglie o modifico il catalogo documentale.
NVD_MAPPINGS = {
    "command_execution": document_mapping("process_execution"),
    "file_access": document_mapping("file_access"),
    "file_write": (
        "file_write", ("open", "openat", "openat2", "creat"),
        ("fd.name", "proc.name", "evt.is_open_write", "evt.is_open_create", "evt.failed"),
    ),
}


def observable_from_description(description):
    """Ipotesi specifiche dalla descrizione: da sole non generano candidati."""
    mapping = {"command_execution": "process_execution",
               "file_access": "file_access", "file_write": "file_write"}
    return [
        behavior for behavior in NVD_OBSERVABLE_PATTERNS
        if description_support(description, mapping[behavior])
        or any(re.search(pattern, description or "", re.I)
               for pattern in NVD_OBSERVABLE_PATTERNS[behavior])
    ]


def select_cve(row, rules, readmes, pocs=()):
    """Combina proposte documentali senza confonderle con eventi osservati.

    candidato: proposta documentale motivata, non conferma sperimentale.
    da_verificare: associazione debole, parziale o solo descrizione.
    evidenza_insufficiente: nessuna associazione documentale utilizzabile.
    """
    behaviors, observations, sources, notes = [], [], [], []
    has_candidate = False
    needs_review = False
    mapped_sources = set()
    description = row.get("description", "")
    nvd_url = "https://nvd.nist.gov/vuln/detail/" + row["cve_id"]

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

    def add_mapping(behavior, source, mapping=None):
        mapping = mapping if mapping is not None else document_mapping(behavior)
        if mapping is None:
            return False
        key, suggested_events, suggested_fields = mapping
        known = tuple(event for event in suggested_events if event in SYSTEM_EVENTS)
        if not known:
            return False
        fields = tuple(field for field in suggested_fields if field_documented(field, known))
        if not fields:
            return False
        label = capability_label(key)
        # Non duplicare la medesima ipotesi quando la fonte cita piu' volte il comportamento.
        source_key = (behavior, source, known, fields)
        if source_key in mapped_sources:
            return True
        mapped_sources.add(source_key)
        behaviors.append(BEHAVIOR_LABELS.get(behavior, behavior))
        observations.append(Observation(
            source=source,
            event_capabilities={event: (label,) for event in known},
            fields=fields,
            basis="hypothesis",
        ))
        event_notes(known)
        return True

    def apply_documentary_evidence(item, source, locator=""):
        """Candidatura = ipotesi ragionevole, non certezza runtime.

        Una dichiarazione concreta sul bersaglio e' sufficiente. Un indizio
        contestuale richiede una conseguenza compatibile gia' descritta
        per questa CVE. Due indizi deboli non vengono sommati.
        """
        nonlocal has_candidate, needs_review
        behavior = item.get("behavior", "")
        mapping = NVD_MAPPINGS.get(behavior)
        mapped = bool(behavior and add_mapping(behavior, source, mapping))
        strength = item.get("strength")
        corroboration = ""
        if mapped and strength == "contextual":
            corroboration = description_support(
                description, behavior,
                allow_generic_execution=(
                    behavior == "process_execution"
                    and item.get("evidence_kind") == "execution_api_in_attack_section"
                ),
            )
        candidate = mapped and (strength == "documented" or bool(corroboration))
        if candidate:
            has_candidate = True
        else:
            needs_review = True

        prefix = source + ((" [" + locator + "]") if locator else "")
        reason = item.get("reason") or "Relazione col bersaglio non dimostrata."
        if corroboration:
            remember_source("NVD", nvd_url)
            notes.append(f"{prefix}: ipotesi documentale motivata; {reason} NVD: {corroboration}.")
        elif candidate:
            notes.append(f"{prefix}: ipotesi documentale motivata; {reason}.")
        else:
            notes.append(f"{prefix}: indizio da verificare; {reason}")
        if candidate:
            notes.append("Candidatura documentale: operazione plausibile sul bersaglio; syscall e campi da confermare.")

    # 1. Regole gia' associate alla CVE nel dataset.
    for rule in rules:
        status = rule["status"]
        maturity = rule.get("maturity")
        if maturity:
            notes.append(f"{rule['source']}: maturita' nel dataset = {maturity}.")
        if rule.get("enabled_declared") is False:
            notes.append(f"{rule['source']}: dichiarata disabilitata nel dataset.")
            if status == "parsed":
                status = "partial"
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
        for item in readme["evidence"]:
            heading = item.get("heading", "")
            number = item.get("line_in_section")
            locator = heading + (f", riga nella sezione {number}" if number else "")
            apply_documentary_evidence(item, readme["source"], locator)
            path = item.get("matched_path")
            if path:
                notes.append("Percorso nel documento (" + path + "): verificare apertura dal bersaglio.")

    # 3. Analisi statica di fonti gia' collegate al pool. Le fonti
    # non disponibili restano esplicite; non sono evidenze positive.
    for poc in pocs:
        label = "PoC " + poc.get("fonte_poc", "")
        remember_source(label, poc.get("url", ""))
        filename = poc.get("file", "")
        if poc.get("nota"):
            prefix = label + ((" [" + filename + "]") if filename else "")
            notes.append(prefix + ": " + poc["nota"])
        for item in poc.get("evidence", ()):
            locator = filename
            if item.get("line"):
                locator += f":{item['line']}"
            # Includi un identificatore del testo letto, senza esporre
            # frammenti di codice o istruzioni operative.
            digest = poc.get("sha256", "")
            if digest:
                locator += " (sha256 " + digest[:12] + ")"
            apply_documentary_evidence(item, label, locator)

    # 4. Fallback NVD: solo se le fonti piu' specifiche non hanno
    # gia' fornito eventi. Distinguere comportamento generico da ipotesi
    # di sensore. Il solo testo NVD non produce mai un candidato forte.
    if not any(observation.event_capabilities for observation in observations):
        description_behaviors = evidence_from_description(description)
        specific = observable_from_description(description)
        if description_behaviors or specific:
            remember_source("NVD", nvd_url)
            behaviors.extend(BEHAVIOR_LABELS.get(key, key) for key in description_behaviors)
            if not has_candidate:
                needs_review = True
            mapped = []
            for key in specific:
                if add_mapping(key, "NVD", NVD_MAPPINGS[key]):
                    mapped.append(BEHAVIOR_LABELS.get(key, key))
            if mapped:
                notes.append("Descrizione NVD: ipotesi di sensore per "
                             + ", ".join(mapped)
                             + "; verificare che il comportamento avvenga sul bersaglio.")
                if "file_write" in specific:
                    notes.append("Flag di scrittura/creazione da verificare per l'evento effettivo.")
            else:
                notes.append("Descrizione NVD: non sufficiente per associare una syscall.")
    if not sources:
        remember_source("NVD", nvd_url)

    # Una fonte indipendente e sufficientemente motivata non viene
    # invalidata da una fonte secondaria debole: le note restano visibili.
    if has_candidate:
        status = "candidato"
        if needs_review:
            notes.append("Almeno una associazione documentale motivata; gli altri indizi restano da verificare.")
    elif needs_review:
        status = "da_verificare"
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
