"""Un solo CSV descrittivo, senza ranking, stati o raccomandazioni."""
from __future__ import annotations
from dataclasses import dataclass

from .falco_capabilities import EVENTS
from .utils import uniq

MATRIX_COLUMNS = [
    "cve_id", "tipo_vulnerabilita", "tipologia_attacco", "macrofamiglia_falco",
    "syscall_falco", "tracepoint_falco", "campi_falco", "indicatore_atteso",
]


@dataclass(frozen=True)
class Observation:
    events: tuple[str, ...]
    families: tuple[str, ...]
    fields: tuple[str, ...]
    indicator: str


def matrix_row(cve_id, *, vulnerability, attacks, observations):
    """Non attribuisce a ogni syscall tutti i campi delle altre associazioni."""
    events = uniq(event for obs in observations for event in obs.events)
    field_groups = {}
    for obs in observations:
        if obs.fields:
            key = tuple(sorted(obs.events))
            field_groups.setdefault(key, []).extend(obs.fields)
    fields = []
    for group, values in field_groups.items():
        field_list = ", ".join(sorted(set(values)))
        if len(field_groups) == 1 and group:
            fields.append(field_list)
        else:
            fields.append((", ".join(group) if group else "Evento non risolto") + ": " + field_list)
    indicators = uniq(obs.indicator for obs in observations)
    return {
        "cve_id": cve_id,
        "tipo_vulnerabilita": "; ".join(uniq(vulnerability)),
        "tipologia_attacco": "; ".join(uniq(attacks)) or "Non determinata",
        "macrofamiglia_falco": "; ".join(sorted(set(
            family for obs in observations for family in obs.families), key=str.casefold)),
        "syscall_falco": ", ".join(sorted(e for e in events if EVENTS[e]["kind"] == "syscall")),
        "tracepoint_falco": ", ".join(sorted(e for e in events if EVENTS[e]["kind"] == "tracepoint")),
        "campi_falco": " | ".join(fields),
        "indicatore_atteso": " | ".join(indicators) or "Non determinato a livello di sistema.",
    }
