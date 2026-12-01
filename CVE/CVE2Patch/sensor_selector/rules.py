"""Estrazione lessicale di eventi e campi dalle regole Falco del dataset.

Non e' un interprete completo delle condizioni: macro o liste esterne,
negazioni, eccezioni e override possono richiedere revisione manuale.
"""
from __future__ import annotations

import re
import yaml

from .utils import norm_name, uniq

FALCO_FIELD = re.compile(
    r"\b(?:evt|syscall|proc|fd|user|group|container|fs|thread|k8s)\."
    r"[a-zA-Z_][\w.]*(?:\[[^\]\n]+\])?"
)
EVENT_CLAUSE = re.compile(
    r"\b(?:evt|syscall)\.type\s*(?:==|=|\bin\b)\s*"
    r"(\([^)]*\)|\"[\w]+\"|'[\w]+'|[a-zA-Z0-9_]+)"
)
TOKEN = re.compile(r"""(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')|\b[A-Za-z_][\w.]*\b""")


def expand_falco_macros(condition, macros, depth=0, visited=frozenset()):
    """Espande solo macro locali senza modificare stringhe letterali."""
    if depth >= 8:
        return condition

    def replace(match):
        name = match.group(0)
        if name not in macros or name in visited:
            return name
        child = expand_falco_macros(macros[name], macros, depth + 1, visited | {name})
        return "(" + child + ")"

    return TOKEN.sub(replace, condition)


def falco_event_types(expression, lists=None):
    """Raccoglie i tipi evento citati in confronti espliciti, non valutati."""
    lists = lists or {}

    def resolve(value, visited=frozenset()):
        if value in visited:
            return []
        if value in lists:
            result = []
            for item in lists[value]:
                if isinstance(item, str):
                    result.extend(resolve(item, visited | {value}))
            return result
        return [value] if re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_]*", value) else []

    events = []
    for match in EVENT_CLAUSE.finditer(expression):
        for value in re.findall(r"\b[a-zA-Z][a-zA-Z0-9_]*\b", match.group(1)):
            events.extend(resolve(value))
    return sorted(set(events))


def parse_falco(text, expected_name):
    items = []
    for doc in yaml.safe_load_all(text):
        if isinstance(doc, list):
            items.extend(x for x in doc if isinstance(x, dict))
        elif isinstance(doc, dict):
            items.append(doc)
    macros = {str(x["macro"]): str(x.get("condition") or "") for x in items if x.get("macro")}
    lists = {str(x["list"]): x["items"] for x in items
             if x.get("list") and isinstance(x.get("items"), list)}

    # Non associare alla CVE una regola qualsiasi contenuta nello stesso file.
    matches = [x for x in items if x.get("rule") and expected_name
               and norm_name(x["rule"]) == norm_name(expected_name)]
    if len(matches) != 1:
        raise ValueError("nome regola mancante, non trovato o ambiguo")
    rule = matches[0]
    source = str(rule.get("source") or "syscall")
    if source != "syscall":
        return {"status": "non_syscall", "events": [], "fields": [],
                "note": "Sorgente Falco diversa da syscall: " + source}

    expanded = expand_falco_macros(str(rule.get("condition") or ""), macros)
    events = falco_event_types(expanded, lists)
    # Evita di estrarre nomi di campo da stringhe letterali.
    field_expression = re.sub(r"""(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')""", "", expanded)
    fields = sorted(set(FALCO_FIELD.findall(field_expression)))
    status = "parsed" if events and fields else "partial"
    notes = []
    if not events:
        notes.append("Eventi non espliciti; verificare macro e liste.")
    if not fields:
        notes.append("Nessun campo esplicito estratto.")
    if rule.get("enabled") is False:
        status = "partial"
        notes.append("Regola disabilitata.")
    if rule.get("append") or rule.get("override"):
        status = "partial"
        notes.append("Regola con estensioni/override: risolvere il contesto completo.")
    notes.append("Estrazione lessicale: verificare condizione, macro ed eccezioni.")
    return {"status": status, "events": events, "fields": fields, "note": " ".join(notes)}


def inspect_rule(url, name, cache):
    """Legge solo il file indicato e identifica esattamente la regola per nome."""
    result = {"source": "Falco" + (": " + name if name else ""),
              "url": url, "status": "", "events": [], "fields": [], "note": ""}
    content, err, _ = cache.get(url)
    if err:
        result.update(status="unavailable", note=err)
        return result
    try:
        result.update(parse_falco(content, name))
    except (ValueError, TypeError, KeyError, yaml.YAMLError) as exc:
        result.update(status="parse_error", note=str(exc)[:180])
    return result
