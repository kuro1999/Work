"""Schema dell'unica matrice prodotta dal Sensor Selector.

I gruppi conservano la provenienza e l'ambito dei campi: non si crea un
prodotto cartesiano tra tutti gli eventi e tutti i campi della CVE.
"""
from __future__ import annotations

from dataclasses import dataclass

from .utils import uniq

MATRIX_COLUMNS = [
    "cve_id", "comportamento", "capacita_falco", "eventi_falco",
    "campi_falco", "fonte", "link_fonte", "stato", "nota",
]


@dataclass(frozen=True)
class Observation:
    source: str
    event_capabilities: dict[str, tuple[str, ...]]
    fields: tuple[str, ...]
    # "rule": campi estratti dalla condizione, non assegnati ai singoli rami.
    # "hypothesis": mappatura documentale di eventi alternativi e campi esemplificativi.
    basis: str
    # True soltanto se l'estrazione ha un unico evento esplicito riconosciuto
    # e nessun altro riferimento ambiguo. Non e' una prova di compatibilita' runtime.
    single_event: bool = False


def matrix_row(cve_id, *, behaviors, observations, sources, status, notes):
    """Mantiene le nove colonne e rende esplicito l'ambito di ogni gruppo."""
    sources = list(dict.fromkeys((label, url) for label, url in sources if label and url))
    by_capability = {}
    field_groups = []
    for observation in observations:
        events = tuple(observation.event_capabilities)
        for event, labels in observation.event_capabilities.items():
            for label in labels:
                by_capability.setdefault(label, []).append(event)

        if not observation.fields:
            continue
        fields = ", ".join(sorted(set(observation.fields)))
        if observation.basis == "hypothesis":
            header = " / ".join(events) + " (ipotesi alternativa; " + observation.source + ")"
        elif observation.single_event and len(events) == 1:
            header = events[0] + " (" + observation.source + "; condizione)"
        elif events:
            header = observation.source + " [eventi: " + ", ".join(events) + "; ambito campi non risolto]"
        else:
            header = observation.source + " [evento non risolto]"
        field_groups.append(header + ": " + fields)

    return {
        "cve_id": cve_id,
        "comportamento": "; ".join(uniq(behaviors)),
        "capacita_falco": "; ".join(sorted(by_capability, key=str.casefold)),
        "eventi_falco": " | ".join(
            label + ": " + ", ".join(sorted(set(events)))
            for label, events in sorted(by_capability.items(), key=lambda pair: pair[0].casefold())),
        "campi_falco": " | ".join(uniq(field_groups)),
        "fonte": "; ".join(label for label, _ in sources),
        "link_fonte": "; ".join(url for _, url in sources),
        "stato": status,
        "nota": " | ".join(uniq(notes)),
    }
