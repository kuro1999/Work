"""Schema dell'unica matrice prodotta dal Sensor Selector."""
from __future__ import annotations

from .utils import uniq

MATRIX_COLUMNS = [
    "cve_id",
    "comportamento",
    "capacita_falco",
    "eventi_falco",
    "campi_falco",
    "fonte",
    "link_fonte",
    "stato",
    "nota",
]


def matrix_row(cve_id, *, behaviors, capabilities, events, fields, sources,
               status, notes):
    """Mantiene i nomi reali dei campi Falco, senza traduzioni generiche.

    Le fonti e i relativi link restano nello stesso ordine.
    """
    sources = list(dict.fromkeys((label, url) for label, url in sources if label and url))
    return {
        "cve_id": cve_id,
        "comportamento": "; ".join(uniq(behaviors)),
        "capacita_falco": "; ".join(uniq(capabilities)),
        "eventi_falco": "; ".join(sorted(set(events))),
        "campi_falco": "; ".join(sorted(set(fields))),
        "fonte": "; ".join(label for label, _ in sources),
        "link_fonte": "; ".join(url for _, url in sources),
        "stato": status,
        "nota": " | ".join(uniq(notes)),
    }
