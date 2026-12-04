"""Estrazione lessicale di eventi e campi dalle regole Falco del dataset.

Non e' un interprete completo delle condizioni: macro o liste esterne,
negazioni, eccezioni e override possono richiedere revisione manuale.
"""
from __future__ import annotations

import re
import yaml

from .utils import norm_name

QUOTED = re.compile(r"""(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')""")
FALCO_FIELD = re.compile(
    r"\b(?:evt|syscall|proc|fd|fdlist|user|group|container|fs|thread|k8s)\."
    r"[a-zA-Z_][\w.]*(?:\[[^\]\n]+\])?"
)
EVENT_CLAUSE = re.compile(
    r"\b(evt|syscall)\.type\s*(?:==|=|\bin\b)\s*"
    r"(\([^)]*\)|\"[\w]+\"|'[\w]+'|[a-zA-Z0-9_]+)"
)
EVENT_BOOLEAN = re.compile(
    r"\bevt\.type\.is\.([a-zA-Z][\w]*)\s*(?:==|=)\s*(?:true|1)\b",
    re.I,
)
OPEN_FLAG = re.compile(
    r"\b(evt\.is_open_(?:read|write|create))\s*(?:==|=)\s*(?:true|1)\b",
    re.I,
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


def _literal_mask(expression):
    """Mantiene le posizioni, rimuovendo il contenuto delle stringhe."""
    return QUOTED.sub(lambda match: " " * len(match.group(0)), expression)


def _is_negated(masked, position):
    """Riconosce negazioni dirette o blocchi tra parentesi negati.

    In caso di doppia negazione resta conservativo; non valuta la logica.
    """
    prefix = masked[:position]
    if re.search(r"\bnot\s*$", prefix, re.I):
        return True
    stack = []
    for match in re.finditer(r"[()]", prefix):
        if match.group(0) == "(":
            negated = bool(re.search(r"\bnot\s*$", prefix[:match.start()], re.I))
            stack.append(negated or (stack[-1] if stack else False))
        elif stack:
            stack.pop()
    return bool(stack and stack[-1])


def falco_event_references(expression, lists=None):
    """Raccoglie riferimenti positivi espliciti a evt.type/syscall.type.

    Le negazioni riconoscibili non sono trasformate in eventi positivi.
    I nomi di liste non risolte rimangono riferimenti da verificare.
    """
    lists = lists or {}
    masked = _literal_mask(expression)

    def resolve(value, visited=frozenset()):
        if value in visited:
            return [value]  # segnala un riferimento circolare/non risolto
        if value in lists:
            result = []
            for item in lists[value]:
                if isinstance(item, str):
                    result.extend(resolve(item, visited | {value}))
            return result
        return [value] if re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]*", value) else []

    refs = set()
    for match in EVENT_CLAUSE.finditer(expression):
        # Non estrarre una pseudo-condizione scritta dentro una stringa.
        if not masked[match.start():match.start()+1].strip():
            continue
        if _is_negated(masked, match.start()):
            continue
        selector, rhs = match.groups()
        for value in re.findall(r"\b[a-zA-Z_][a-zA-Z0-9_]*\b", rhs):
            refs.update((selector, event) for event in resolve(value))
    for match in EVENT_BOOLEAN.finditer(expression):
        if masked[match.start():match.start()+1].strip() and not _is_negated(masked, match.start()):
            refs.add(("evt", match.group(1)))
    return sorted(refs)


def positive_open_flags(expression):
    """Solo confronti positivi espliciti, non semplici citazioni dei campi."""
    masked = _literal_mask(expression)
    return sorted(set(match.group(1).lower() for match in OPEN_FLAG.finditer(masked)
                      if not _is_negated(masked, match.start())))


def extract_fields(expression):
    """Mantiene gli indici dei campi, ma ignora campi citati in stringhe."""
    masked = _literal_mask(expression)
    return sorted(set(match.group(0) for match in FALCO_FIELD.finditer(expression)
                      if masked[match.start():match.start()+1].strip()))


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
                "references": [], "note": "Sorgente Falco diversa da syscall: " + source}

    expanded = expand_falco_macros(str(rule.get("condition") or ""), macros)
    references = falco_event_references(expanded, lists)
    events = sorted(set(event for _, event in references))
    fields = extract_fields(expanded)
    status = "parsed" if events and fields else "partial"
    notes = []
    if not events:
        notes.append("Eventi positivi non espliciti; verificare macro, liste e negazioni.")
    if not fields:
        notes.append("Nessun campo esplicito estratto.")
    if rule.get("enabled") is False:
        status = "partial"
        notes.append("Regola disabilitata.")
    if rule.get("append") or rule.get("override"):
        status = "partial"
        notes.append("Regola con estensioni/override: risolvere il contesto completo.")
    notes.append("Estrazione lessicale; non valuta integralmente la logica della condizione.")
    description = " ".join(str(rule.get("desc") or "").split())[:240]
    return {"status": status, "events": events, "references": references,
            "description": description,
            "fields": fields, "positive_open_flags": positive_open_flags(expanded),
            "note": " ".join(notes)}


def inspect_rule(url, name, cache):
    """Legge solo il file indicato e identifica esattamente la regola per nome."""
    result = {"source": "Falco" + (": " + name if name else ""),
              "url": url, "status": "", "events": [], "references": [],
              "fields": [], "note": ""}
    content, err, _ = cache.get(url)
    if err:
        result.update(status="unavailable", note=err)
        return result
    try:
        result.update(parse_falco(content, name))
    except (ValueError, TypeError, KeyError, yaml.YAMLError) as exc:
        result.update(status="parse_error", note=str(exc)[:180])
    return result
