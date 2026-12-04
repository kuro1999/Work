"""Caratterizzazione descrittiva di una CVE; nessuna decisione sul sensore.

Le operazioni attribuite al bersaglio generano ipotesi documentali. Le
regole esistenti forniscono riferimenti lessicali, non tracce sperimentali.
"""
from __future__ import annotations
import logging

from .evidence import description_support
from .falco_capabilities import (
    EVENTS, SYSTEM_EVENTS, capability_label, document_mapping, event_families,
    field_documented,
)
from .presentation import Observation, matrix_row
from .taxonomy import attack_types, vulnerability_types, OPERATION_ATTACKS

LOGGER = logging.getLogger(__name__)

INDICATORS = {
    "process_execution": "Possibile avvio di un processo esterno da parte del componente vulnerabile; processo genitore, eseguibile e argomenti da verificare.",
    "file_access": "Possibile apertura in lettura di un file interessato dalla vulnerabilita'; percorso, processo e risultato da verificare.",
    "file_write": "Possibile apertura in scrittura o creazione di un file interessato dalla vulnerabilita'; percorso, processo e risultato da verificare.",
}


def _mapping_for_operation(behavior, description, basis):
    mapping = document_mapping(behavior)
    if mapping is None:
        return None
    key, events, fields = mapping
    events = tuple(e for e in events if e in SYSTEM_EVENTS)
    fields = tuple(f for f in fields if field_documented(f, events))
    if not events or not fields:
        return None
    indicator = INDICATORS[behavior]
    if behavior == "file_access" and any(
        phrase in description.casefold() for phrase in ("path traversal", "directory traversal")
    ):
        indicator = ("Possibile apertura in lettura di un file al di fuori della directory consentita "
                     "da parte del processo vulnerabile; percorso e risultato da verificare.")
    return Observation(events, (capability_label(key),), fields,
                       f"Ipotesi documentale ({basis}): {indicator}")


def _rule_observation(cve_id, rule):
    """Raccoglie i riferimenti positivi di una regola, non le syscall osservate."""
    if rule.get("status") not in {"parsed", "partial"}:
        LOGGER.warning("%s: regola %s non utilizzata (%s).",
                       cve_id, rule.get("source", "Falco"), rule.get("status"))
        return None
    refs = rule.get("references") or [("evt", event) for event in rule.get("events", ())]
    events = tuple(sorted({
        event for selector, event in refs if event in SYSTEM_EVENTS
        and not (selector == "syscall" and EVENTS[event]["kind"] != "syscall")
    }))
    invalid = [(selector, event) for selector, event in refs if event not in SYSTEM_EVENTS
               or (selector == "syscall" and EVENTS[event]["kind"] != "syscall")]
    if invalid:
        LOGGER.warning("%s: riferimenti eventi non risolti nella regola %s: %s.",
                       cve_id, rule.get("source", "Falco"), ", ".join(e for _, e in invalid))
    fields = tuple(f for f in rule.get("fields", ()) if field_documented(f, events))
    unresolved = set(rule.get("fields", ())) - set(fields)
    if unresolved:
        LOGGER.warning("%s: campi non risolti nella regola %s: %s.",
                       cve_id, rule.get("source", "Falco"), ", ".join(sorted(unresolved)))
    if not events and not fields:
        return None
    families = []
    for event in events:
        # Non attribuire flag/campi comuni a tutti i rami di una regola.
        scoped_fields = ()
        if len(events) == 1 and not invalid:
            scoped_fields = tuple(rule.get("positive_open_flags", ())) + tuple(
                f for f in fields if f in {"evt.buffer", "evt.buflen"})
        families.extend(capability_label(key) for key in event_families(event, scoped_fields))
    qualifiers = []
    if rule.get("status") == "partial" or rule.get("enabled_declared") is False:
        qualifiers.append("regola parziale o disabilitata")
    if len(events) != 1 or invalid:
        qualifiers.append("ambito dei campi non risolto")
    if invalid or unresolved:
        qualifiers.append("riferimenti non risolti")
    suffix = "; " + "; ".join(qualifiers) if qualifiers else ""
    label = rule.get("source", "Falco")
    description = rule.get("description", "")
    signal = (" Descrizione della regola: " + description) if description else ""
    indicator = (f"Riferimenti documentali da {label} ({', '.join(events) or 'evento non risolto'}{suffix});"
                 f" condizione e telemetria da verificare.{signal}")
    return Observation(events, tuple(dict.fromkeys(families)), fields, indicator)


def characterize_cve(row, rules=(), readmes=(), pocs=()):
    """Ogni CVE produce una riga; la classificazione NVD avviene sempre."""
    cve_id = row["cve_id"]
    description = " ".join((row.get("description") or "").split())
    vulnerabilities = vulnerability_types(row)
    attacks = attack_types(description)
    observations = []
    operations = {}

    # Solo operazioni concrete esplicitamente descritte, non CWE o RCE generica.
    for behavior in OPERATION_ATTACKS:
        if description_support(description, behavior):
            operations.setdefault(behavior, []).append("descrizione CVE")

    # Affermazioni concrete e indizi contestuali corroborati. Un indizio
    # ambiguo da solo non genera un'associazione a syscall/campi.
    for source in (*readmes, *pocs):
        label = source.get("source") or source.get("fonte_poc") or "documentazione"
        for item in source.get("evidence", ()):
            behavior = item.get("behavior", "")
            if behavior not in OPERATION_ATTACKS:
                continue
            strength = item.get("strength")
            if strength == "documented" or (
                strength == "contextual" and description_support(
                    description, behavior,
                    allow_generic_execution=(behavior == "process_execution"
                                             and item.get("evidence_kind") == "execution_api_in_attack_section"),
                )
            ):
                operations.setdefault(behavior, []).append(label)

    for behavior, sources in operations.items():
        obs = _mapping_for_operation(behavior, description, ", ".join(dict.fromkeys(sources)))
        if obs:
            observations.append(obs)
            # L'operazione non e' un tipo di vulnerabilita'. Aggiungerla
            # all'attacco soltanto se non e' gia' rappresentata.
            equivalents = {
                "process_execution": {"Esecuzione comandi", "Esecuzione processi esterni"},
                "file_access": {"Accesso non autorizzato a file", "Accesso a file"},
                "file_write": {"Scrittura non autorizzata di file", "Scrittura di file"},
            }
            if not equivalents[behavior].intersection(attacks):
                attacks.append(OPERATION_ATTACKS[behavior])

    # Le regole arricchiscono gli eventi/campi, senza sostituire i tipi
    # di attacco ricavati dalla descrizione.
    for rule in rules:
        obs = _rule_observation(cve_id, rule)
        if obs:
            observations.append(obs)

    return matrix_row(cve_id, vulnerability=vulnerabilities, attacks=attacks,
                      observations=observations)
