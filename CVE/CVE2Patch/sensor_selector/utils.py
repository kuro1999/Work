"""Utility comuni e configurazione essenziale.

Questo modulo non interpreta vulnerabilita': gestisce i dati di input, gli URL
ammessi e la scrittura dei CSV. Nessuna esecuzione di PoC.
"""
from __future__ import annotations
import csv
import json
import re
from pathlib import Path
from urllib.parse import urlsplit

USER_AGENT = "CVE2Patch-Sensor-Selector (academic observability analysis)"
MAX_BYTES = 4 * 1024 * 1024
POC_MAX_BYTES = 200_000
POC_API_BUDGET_DEFAULT = 45


def uniq(xs):
    return list(dict.fromkeys(x for x in xs if x))


def json_list(raw, column):
    """Le colonne strutturate del pool sono liste JSON, non stringhe CSV.

    Una lista vuota e' valida; un valore malformato non deve far perdere
    silenziosamente le fonti della CVE.
    """
    try:
        values = json.loads(raw or "[]")
    except (ValueError, TypeError) as exc:
        raise ValueError(f"{column}: JSON non valido") from exc
    if not isinstance(values, list):
        raise ValueError(f"{column}: attesa una lista JSON")
    return values


def csv_items(raw, column="lista"):
    """Legge una lista JSON di stringhe, preservandone l'ordine."""
    items = json_list(raw, column)
    if any(not isinstance(item, str) for item in items):
        raise ValueError(f"{column}: attese stringhe")
    return uniq(item.strip() for item in items)


def falco_rule_refs(raw):
    """Formato reale del notebook: nome e URL sono nello stesso oggetto."""
    refs = []
    seen = set()
    for item in json_list(raw, "falco_rules"):
        if not isinstance(item, dict):
            raise ValueError("falco_rules: attesi oggetti con rule_name e url")
        name, url = item.get("rule_name"), item.get("url")
        if not isinstance(name, str) or not name.strip() or not isinstance(url, str) or not url.strip():
            raise ValueError("falco_rules: rule_name e url obbligatori")
        name, url = name.strip(), url.strip()
        key = (name, url)
        if key in seen:
            continue
        seen.add(key)
        refs.append({
            "rule_name": name,
            "url": url,
            "maturity": str(item.get("maturity") or ""),
            "enabled_declared": item.get("enabled_declared"),
        })
    return refs


def vulhub_readme_paths(raw):
    """Traduce i link gia' presenti in environment_refs in percorsi README.

    Non verifica la disponibilita' di un ambiente e non filtra alcuna CVE.
    URL di altre piattaforme non sono supportati da questo parser documentale.
    """
    paths = []
    for url in csv_items(raw, "environment_refs"):
        try:
            parsed = urlsplit(url)
        except ValueError:
            continue
        parts = parsed.path.strip("/").split("/")
        if (parsed.scheme != "https" or parsed.netloc.lower() != "github.com"
                or len(parts) != 6
                or parts[:4] != ["vulhub", "vulhub", "tree", "master"]):
            continue
        path = "/".join(parts[4:])
        try:
            safe_vulhub_readme_url(path)
        except ValueError:
            continue
        paths.append(path)
    return uniq(paths)


def norm_name(name):
    return " ".join(str(name).casefold().split())


def default_input():
    """Trova il dataset con lo script nella cartella CVE oppure in CVE2Patch.

    Non dipende dalla directory da cui si lancia Python: usa anche la
    posizione del pacchetto. --input resta disponibile per percorsi diversi.
    """
    script_dir = Path(__file__).resolve().parent.parent
    cwd = Path.cwd().resolve()
    roots = [script_dir, script_dir / "CVE2Patch", script_dir.parent,
             script_dir.parent / "CVE2Patch", cwd, cwd / "CVE2Patch"]
    for root in uniq(roots):
        candidate = root / "output" / "initial_pool.csv"
        if candidate.is_file():
            return candidate
    raise FileNotFoundError(
        "Non trovo output/initial_pool.csv. Metti questo script in CVE2Patch o nella "
        "cartella CVE, oppure usa --input CVE2Patch/output/initial_pool.csv"
    )


def github_raw_url(public_url):
    """Accetta solo link YAML al repository ufficiale delle regole Falco."""
    p = urlsplit(public_url)
    if p.scheme != "https" or p.netloc.lower() != "github.com":
        raise ValueError("Sorgente non autorizzata (richiesto github.com via HTTPS)")
    pieces = p.path.strip("/").split("/")
    owner, repo = "falcosecurity", "rules"
    if (len(pieces) < 5 or pieces[0].lower() != owner.lower()
            or pieces[1].lower() != repo.lower() or pieces[2] != "blob"):
        raise ValueError("URL non corrispondente al repository previsto")
    branch = pieces[3]
    tail = pieces[4:]
    if not (branch in ("main", "master") or re.fullmatch(r"[a-fA-F0-9]{40}", branch)) or not tail or any(x in (".", "..", "") for x in tail):
        raise ValueError("Branch o percorso non supportato")
    if not tail[-1].endswith((".yaml", ".yml")):
        raise ValueError("Il link non punta a una regola YAML")
    return f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/" + "/".join(tail)


def safe_vulhub_readme_url(path: str) -> str:
    """Evita path traversal/SSRF; la sorgente e' sempre il repository Vulhub."""
    parts = str(path).split("/")
    if len(parts) != 2 or any(not re.fullmatch(r"[A-Za-z0-9._-]+", p) or p in (".", "..") for p in parts):
        raise ValueError("Percorso Vulhub non supportato")
    return f"https://raw.githubusercontent.com/vulhub/vulhub/master/{parts[0]}/{parts[1]}/README.md"


def write_csv(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        raise ValueError("Nessun risultato da scrivere")
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


# Non bastano due richieste HTTP: una *chain multi-CVE* richiede due
# vulnerabilita' distinte. Per evitare falsi positivi, richiediamo sia
# almeno due CVE che un'espressione esplicita di dipendenza/catena.
_CVE_ID = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
_CHAIN_WORDS = re.compile(
    r"\b(?:exploit[ -]?chain|vulnerability[ -]?chain|cve[ -]?chain|"
    r"chain|chaining|chained|combined exploits?|multi[ -]?cve|"
    r"requires? (?:another |a second )?cve|chain of (?:two|multiple) vulnerabilit)\b",
    re.I,
)


def is_explicit_multi_cve_chain(text: str) -> bool:
    """Rileva solo PoC che dichiarano esplicitamente una catena multi-CVE.

    Non esclude PoC con due richieste (es. CraftCMS), ne' un README che
    cita incidentalmente una vecchia CVE nelle note bibliografiche.
    In caso di dubbio restituisce False: il criterio e' volutamente ristretto.
    """
    # Guardiamo l'intestazione e le frasi vicine, non tutti i riferimenti
    # sparsi nel codice/documento.
    header = text[:3500]
    ids = {x.upper() for x in _CVE_ID.findall(header)}
    if len(ids) < 2:
        return False
    for hit in _CHAIN_WORDS.finditer(header):
        neighborhood = header[max(0, hit.start()-350):min(len(header), hit.end()+500)]
        if len({x.upper() for x in _CVE_ID.findall(neighborhood)}) >= 2:
            return True
    return False
