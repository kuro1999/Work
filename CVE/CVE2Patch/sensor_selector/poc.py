"""Acquisizione limitata e analisi statica di fonti gia' associate al pool.

GitHub, Metasploit e Exploit-DB: solo testo, mai esecuzione o ricerca
indiscriminata. Le evidenze sono normalizzate indipendentemente dalla fonte.
"""
from __future__ import annotations
import ast
import csv
import io
import hashlib
import json
import re
import warnings
from pathlib import Path
from urllib.parse import quote, urlsplit

from .utils import POC_MAX_BYTES, is_explicit_multi_cve_chain
from .cache import EDB_INDEX_URL, EDB_RAW_ROOT
from .evidence import cve_ids, source_claims


MAX_REPOSITORIES_PER_CVE = 2
MAX_DIRECT_FILES_PER_CVE = 2
MAX_SUBDIRS_PER_REPO = 1
MAX_MSF_MODULES_PER_CVE = 2
MAX_EDB_FILES_PER_CVE = 2
MAX_GITHUB_API_PER_CVE = MAX_REPOSITORIES_PER_CVE * (1 + MAX_SUBDIRS_PER_REPO)

POC_EXTENSIONS = {'.py', '.sh', '.js', '.php', '.rb', '.go', '.java', '.c', '.pl', '.txt', '.md'}


POC_FILENAME = re.compile(r'(?:^|[^a-z])(?:poc|exploit|attack|exp|cve)[^/]*', re.I)


POC_SKIP = {'setup.py', 'manage.py', 'requirements.py', 'conftest.py', 'docker-compose.py'}


POC_VICTIM_EXEC = re.compile(
    r'(?:\b(?:T\s*\(\s*java\.lang\.Runtime\s*\)|(?:java\.lang\.)?Runtime)\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\('
    r'|ProcessBuilder\s*\('
    r'|__import__\s*\(\s*[\\\'\"]os[\\\'\"]\s*\)\s*\.\s*(?:system|popen)\s*\('
    r'|\b(?:shell_exec|passthru)\s*\()', re.I
)


POC_TRANSPORT = re.compile(r'\b(?:requests\.(?:get|post|put|request)|urllib|httpx\.|'
                           r'http\.client|fetch\s*\(|axios\.|curl\b|wget\b|'
                           r'socket\.|http\.NewRequest|HTTP::|Net::HTTP|'
                           r'request\s*\(|post\s*\()', re.I)


def parse_public_github_poc_url(url, cve_id):
    """Solo URL github.com riferiti UNIVOCAMENTE alla CVE nel repo/percorso."""
    try:
        p = urlsplit(url)
        if p.scheme != 'https' or p.netloc.lower() != 'github.com':
            return None
        parts = p.path.strip('/').split('/')
        if len(parts) < 2 or not all(re.fullmatch(r'[A-Za-z0-9_.-]+', x) for x in parts[:2]):
            return None
        owner, repo = parts[:2]
        if owner in ('.', '..') or repo in ('.', '..'):
            return None
        repo_identity = cve_id in cve_ids(owner + '/' + repo)
        if len(parts) >= 5 and parts[2] == 'blob':
            branch, rel = parts[3], '/'.join(parts[4:])
            if any(x in ('.','..','') for x in parts[4:]) or not re.fullmatch(r'[A-Za-z0-9_.-]+', branch):
                return None
            if not repo_identity and cve_id not in cve_ids(rel):
                return None
            if Path(rel).suffix.lower() not in POC_EXTENSIONS:
                return None
            return ('direct', owner, repo, branch, rel)
        if len(parts) != 2 or not repo_identity:
            return None
        return ('repo', owner, repo, '', '')
    except (ValueError, AttributeError):
        return None


def poc_files_from_directory(body, *, branch, owner, repo):
    """Massimo 2 file: nomi PoC specifici, o main.* solo in repo CVE dedicato."""
    try:
        data = json.loads(body)
    except (ValueError, TypeError):
        return []
    if not isinstance(data, list):
        return []
    ranked = []
    for entry in data:
        if not isinstance(entry, dict) or entry.get('type') != 'file':
            continue
        name = str(entry.get('name') or '')
        if Path(name).suffix.lower() not in POC_EXTENSIONS or name.lower() in POC_SKIP:
            continue
        try:
            if int(entry.get('size') or 0) > POC_MAX_BYTES:
                continue
        except (ValueError, TypeError):
            continue
        score = 2 if POC_FILENAME.search(name) else 1 if name.lower().startswith(('main.', 'run.')) or name.lower() == 'readme.md' else 0
        if not score:
            continue
        url = str(entry.get('download_url') or '')
        u = urlsplit(url)
        if u.scheme != 'https' or u.netloc.lower() != 'raw.githubusercontent.com':
            continue
        # Repo identity controllata anche sul download, senza fidarsi del JSON.
        if not u.path.lower().startswith(f'/{owner}/{repo}/'.lower()):
            continue
        ranked.append((score, name, url))
    ranked.sort(key=lambda x: (-x[0], x[1].casefold()))
    return [(name, url) for _, name, url in ranked[:2]]


def poc_attack_payload_evidence(source, filename):
    """Riconosce solo un sink di processo IN una stringa di payload inviato.

    Evita il falso positivo frequente: `os.system` nel codice Python del PoC
    significa spesso che gira sul computer dell'attaccante, non sul bersaglio.
    """
    if not POC_TRANSPORT.search(source):
        return None
    suffix = Path(filename).suffix.lower()
    if suffix == '.py':
        try:
            # Alcuni PoC contengono stringhe Python con backslash non escapati.
            # Sono avvisi del codice ESTERNO analizzato, non del nostro parser.
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", SyntaxWarning)
                tree = ast.parse(source)
        except (SyntaxError, ValueError):
            return None
        strings = [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)]
        candidates = [s for s in strings if POC_VICTIM_EXEC.search(s)]
        # Per evitare docstring/tutorial non pertinenti, richiedere variabile
        # payload o header esplicita nella sorgente del PoC.
        if not re.search(r'\b(?:payload|header|headers|data|body|params|url|command|cmd)\b', source, re.I):
            return None
        if candidates:
            fragment = candidates[0]
            match = POC_VICTIM_EXEC.search(fragment)
            return fragment[max(0,match.start()-90):match.end()+110].replace('\n',' ')[:260]
    else:
        # Per altri linguaggi richiediamo l'API all'interno di una stringa
        # payload associata a una richiesta HTTP; mai promuovere codice locale
        # non quotato (es. shell `os.system` / builder del PoC).
        for line in source.splitlines():
            match = POC_VICTIM_EXEC.search(line)
            if not match:
                continue
            if re.search(r'\b(?:payload|header|body|data|curl|fetch|request|post|url)\b', line, re.I):
                return line.strip()[:260]
    return None


def poc_file_access_hint(text):
    """Solo indizio, MAI promuovere automaticamente file access a candidato."""
    if re.search(r'(?:/etc/passwd|/etc/shadow|/proc/self/environ)', text, re.I):
        return 'Percorso sensibile nel PoC; accesso dal processo bersaglio non dimostrato.'
    return ''


def _source_result(cve_id, source, url, status, note, *, filename=""):
    return {
        "cve_id": cve_id, "fonte_poc": source, "file": filename, "url": url,
        "stato_estrazione": status, "evidence": [], "nota": note, "sha256": "",
    }


def analyze_poc_file(cve_id, source_name, file_name, raw_url, cache):
    """Analizza soltanto il testo acquisito; conserva grado e localizzatore."""
    data, err = cache.get(raw_url)
    base = _source_result(cve_id, source_name, raw_url,
                          "non_disponibile" if err else "letto", err, filename=file_name)
    if data is None:
        return base
    base["sha256"] = hashlib.sha256(data.encode("utf-8")).hexdigest()
    if data.lstrip().lower().startswith(("<!doctype html", "<html")):
        base.update(stato_estrazione="non_disponibile", nota="Risposta HTML inattesa.")
        return base
    if source_name == "Metasploit":
        # Il nome del modulo puo' non contenere la CVE: verifichiamo le
        # References dichiarate dal modulo ufficiale, senza caricarlo in Ruby.
        refs = {("CVE-" + x).upper() for x in re.findall(
            r"""\[\s*['"]CVE['"]\s*,\s*['"](\d{4}-\d{4,})['"]""", data, re.I)}
        if cve_id not in refs:
            base.update(stato_estrazione="identita_non_verificata",
                        nota="Riferimento CVE non riconosciuto nel modulo.")
            return base
    if source_name == "GitHub":
        mentioned = cve_ids(data)
        if mentioned and cve_id not in mentioned:
            base.update(stato_estrazione="identita_non_verificata",
                        nota="Il testo menziona CVE diverse da quella richiesta.")
            return base
    if is_explicit_multi_cve_chain(data):
        base.update(stato_estrazione="escluso_catena_multi_cve",
                    nota="Fonte con piu' CVE concatenate: evidenza non isolabile.")
        return base

    evidence = source_claims(data, file_name, metasploit=source_name == "Metasploit")
    # Una stringa puo' rappresentare un intento del client, non una
    # operazione realmente eseguita sul bersaglio: resta un indizio.
    if poc_attack_payload_evidence(data, file_name):
        evidence.append({
            "behavior": "process_execution", "strength": "partial", "line": None,
            "reason": "segnale di esecuzione nel testo; relazione con il bersaglio da verificare",
        })
    hint = poc_file_access_hint(data)
    if hint:
        evidence.append({"behavior": "", "strength": "partial", "line": None, "reason": hint})
    if evidence:
        base.update(stato_estrazione="evidenze", evidence=evidence)
    else:
        base.update(stato_estrazione="nessun_pattern_esplicito",
                    nota="Nessuna operazione host esplicita riconosciuta nel testo.")
    return base


def _safe_parts(path):
    parts = path.split("/")
    return parts if all(re.fullmatch(r"[A-Za-z0-9._-]+", x) and x not in (".", "..") for x in parts) else []


def _candidate_subdirectories(body):
    """Al massimo una sottocartella immediata con nome pertinente."""
    try:
        entries = json.loads(body)
    except (ValueError, TypeError):
        return []
    if not isinstance(entries, list):
        return []
    candidates = []
    for entry in entries:
        if not isinstance(entry, dict) or entry.get("type") != "dir":
            continue
        path = str(entry.get("path") or entry.get("name") or "")
        if len(_safe_parts(path)) != 1:
            continue
        name = path.casefold()
        if name in {"tests", "test", "docs", "images", "assets", "vendor", ".github", "node_modules"}:
            continue
        score = 2 if POC_FILENAME.search(name) else 1 if name in {"src", "code", "scripts"} else 0
        if score:
            candidates.append((score, path))
    return [path for _, path in sorted(candidates, key=lambda x: (-x[0], x[1].casefold()))[:MAX_SUBDIRS_PER_REPO]]


def gather_github(cve_id, poc_urls, cache):
    findings, refs, seen = [], [], set()
    for url in poc_urls:
        ref = parse_public_github_poc_url(url, cve_id)
        if ref and ref not in seen:
            seen.add(ref)
            refs.append(ref)
    direct = [ref for ref in refs if ref[0] == "direct"]
    repos = [ref for ref in refs if ref[0] == "repo"]

    for _, owner, repo, branch, rel in direct[:MAX_DIRECT_FILES_PER_CVE]:
        raw_url = f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{quote(rel, safe='/')}"
        findings.append(analyze_poc_file(cve_id, "GitHub", rel, raw_url, cache))

    for _, owner, repo, _, _ in repos[:MAX_REPOSITORIES_PER_CVE]:
        root_url = f"https://api.github.com/repos/{owner}/{repo}/contents"
        body, err = cache.get(root_url, api=True)
        if err:
            findings.append(_source_result(cve_id, "GitHub", root_url, "non_disponibile", err))
            continue
        files = poc_files_from_directory(body, branch="", owner=owner, repo=repo)
        # Non scandire ricorsivamente: se in radice manca codice,
        # prova una sottocartella immediata anche quando c'e' un README.
        if not any(Path(name).suffix.lower() not in {".md", ".txt"} for name, _ in files):
            for path in _candidate_subdirectories(body):
                sub_url = root_url + "/" + quote(path, safe="/")
                subbody, suberr = cache.get(sub_url, api=True)
                if suberr:
                    findings.append(_source_result(cve_id, "GitHub", sub_url, "non_disponibile", suberr))
                    continue
                nested = poc_files_from_directory(subbody, branch="", owner=owner, repo=repo)
                if nested:
                    # Conserva al massimo un documento radice e un file
                    # aggiuntivo; niente scansione/download massivi.
                    files = files[:1] + nested[:(2 - min(len(files), 1))]
        if not files:
            findings.append(_source_result(cve_id, "GitHub", root_url, "nessun_pattern_esplicito",
                "Nessun file compatibile nel perimetro di ricerca limitato."))
        for filename, url in files[:2]:
            findings.append(analyze_poc_file(cve_id, "GitHub", filename, url, cache))

    if not refs:
        findings.append(_source_result(cve_id, "GitHub", "", "nessun_riferimento",
            "Nessun riferimento GitHub identificabile per questa CVE."))
    return findings


def gather_metasploit(cve_id, modules, cache):
    """Risolve soltanto i nomi dei moduli gia' indicizzati nel pool."""
    findings = []
    for name in modules[:MAX_MSF_MODULES_PER_CVE]:
        parts = _safe_parts(name)
        if len(parts) < 3 or parts[0] not in {"exploit", "exploits"}:
            findings.append(_source_result(cve_id, "Metasploit", "",
                "identita_non_verificata", "Nome modulo non supportato."))
            continue
        rel = "/".join(["modules", "exploits", *parts[1:]])
        if not rel.endswith(".rb"):
            rel += ".rb"
        url = "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/" + quote(rel, safe="/")
        findings.append(analyze_poc_file(cve_id, "Metasploit", rel, url, cache))
    return findings


def load_edb_index(cache):
    """Indice ufficiale CSV, scaricato una volta e conservato in cache."""
    body, err = cache.get(EDB_INDEX_URL)
    if err:
        return {}, err
    try:
        reader = csv.DictReader(io.StringIO(body))
        if not {"id", "file", "codes"}.issubset(reader.fieldnames or []):
            return {}, "Schema indice Exploit-DB non riconosciuto."
        records = {}
        for row in reader:
            ident = (row.get("id") or "").strip()
            if re.fullmatch(r"[0-9]+", ident):
                records[ident] = ((row.get("file") or "").strip(), row.get("codes") or "")
        return records, ""
    except (csv.Error, TypeError, ValueError):
        return {}, "Indice Exploit-DB non interpretabile."


def gather_exploitdb(cve_id, ids, index, index_error, cache):
    """Usa esclusivamente gli EDB-ID del pool e verifica il riferimento CVE."""
    if not ids:
        return []
    if index_error:
        return [_source_result(cve_id, "Exploit-DB", EDB_INDEX_URL, "non_disponibile", index_error)]
    findings = []
    for ident in ids[:MAX_EDB_FILES_PER_CVE]:
        record = index.get(ident)
        if not re.fullmatch(r"[0-9]+", ident) or not record:
            findings.append(_source_result(cve_id, "Exploit-DB", EDB_INDEX_URL,
                "identita_non_verificata", "EDB-ID non presente nell'indice."))
            continue
        rel, codes = record
        parts = _safe_parts(rel)
        if cve_id not in cve_ids(codes):
            findings.append(_source_result(cve_id, "Exploit-DB", EDB_INDEX_URL,
                "identita_non_verificata", "Associazione CVE-EDB non confermata nell'indice."))
            continue
        if (len(parts) < 3 or parts[0] != "exploits" or Path(rel).stem != ident
                or Path(rel).suffix.lower() not in POC_EXTENSIONS):
            findings.append(_source_result(cve_id, "Exploit-DB", EDB_INDEX_URL,
                "identita_non_verificata", "Percorso o formato testuale non supportato."))
            continue
        url = EDB_RAW_ROOT + quote(rel, safe="/")
        findings.append(analyze_poc_file(cve_id, "Exploit-DB", rel, url, cache))
    return findings


def gather_pocs(cve_id, poc_urls, cache, *, modules=(), edb_ids=(), edb_index=None, edb_error=""):
    """Un'unica rappresentazione delle evidenze, tre sorgenti circoscritte."""
    return (
        gather_github(cve_id, poc_urls, cache)
        + gather_metasploit(cve_id, modules, cache)
        + gather_exploitdb(cve_id, edb_ids, edb_index or {}, edb_error, cache)
    )
