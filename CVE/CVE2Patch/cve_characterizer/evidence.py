"""Estrazione di operazioni documentate sul bersaglio.

Qualita' dell'attribuzione alla fonte (non stati della CVE):
- documented: conseguenza concreta esplicitamente attribuita al bersaglio;
- contextual: indizio concreto da corroborare con la descrizione della CVE;
- partial: indizio ambiguo, non sufficiente per attribuire un'operazione al bersaglio.

Non interpretiamo il risultato come osservazione runtime e non eseguiamo
codice esterno. Le regole lessicali non sono analisi semantica completa.
"""
from __future__ import annotations

import re
from pathlib import Path


_CVE = re.compile(r"(?<![A-Za-z0-9])CVE-\d{4}-\d{4,}(?!\d)", re.I)


def cve_ids(text):
    return {match.upper() for match in _CVE.findall(text or "")}


# Conseguenze specifiche, non la sola etichetta della vulnerabilita'.
# Una RCE generica non implica il lancio di un processo esterno.
_CONSEQUENCES = {
    "process_execution": (
        r"\b(?:remote|arbitrary|os|operating system|shell) command execution\b",
        r"\bcommand injection\b",
        r"\b(?:execut(?:e|es|ed|ing|ion of)|run(?:s|ning)?)\s+(?:arbitrary |external |system |os |operating system |shell )+commands?\b",
        r"\b(?:execut(?:e|es|ed|ing)|run(?:s|ning)?)\s+(?:an? )?(?:external|native) (?:program|process)\b",
    ),
    "file_access": (
        r"\b(?:arbitrary|local|sensitive) file (?:read|disclosure|access|inclusion)\b",
        r"\bfile (?:content|contents) disclosure\b",
        r"\b(?:read(?:s|ing)?|access(?:es|ing)?|retrieve(?:s|d|ing)?|disclos(?:e|es|ed|ing))\s+(?:the )?(?:contents? of )?(?:any|arbitrary|local|sensitive|system|remote) files?\b",
        r"\baccess to (?:any|arbitrary|local|sensitive|system) files?\b",
        r"\b(?:read|access) (?:any|arbitrary|local|sensitive) file(?:s)? on the (?:local |target |server'?s )?filesystem\b",
        r"\bcontents? of (?:an? )?arbitrary\s*\.?\s*files?\b",
        r"\breturn(?:ing|s)? arbitrary files?\b",
        r"\bmap urls? to files? outside\b",
    ),
    "file_write": (
        r"\barbitrary file (?:write|creation|overwrite)\b",
        r"\b(?:write|writes|writing|create|creates|overwrite|overwrites)\s+(?:any|arbitrary|local|sensitive|system) files?\b",
    ),
}
_CODE_EXECUTION = (
    r"\b(?:remote|arbitrary) code execution\b",
    r"\b(?:execute|executes|executing|execution of|run|runs) (?:arbitrary|user[- ](?:supplied|provided))\s+(?:[a-z]+\s+){0,2}code\b",
    r"\barbitrary remote execution\b",
    r"\bremote execution (?:of code|on the remote host)\b",
    r"\brce\b",
)
# Evita associazioni in frasi che escludono l'operazione o parlano di un
# tentativo irrisolto. I modali positivi (can/may) sono ammessi: attestano
# una possibilita' documentata, non un esito sperimentale.
_NEGATED = re.compile(r"\b(?:cannot|can not|never|not|doesn['’]t|does not|fails? to|attempts? to|unable to|prevents?)\b", re.I)
_FENCE = re.compile(r"^\s*(?:```|~~~)")
_COMMENT = re.compile(r"^\s*(?:\#|//|/\*|\*|<!--)\s?(.*)$")
_HEADING = re.compile(r"^\s{0,3}(#{1,6})\s+(.+?)\s*$")
_SETUP = re.compile(r"\b(?:install(?:ation)?|setup|configuration|environment|requirements|prerequisites|build|usage options)\b", re.I)
_ACTOR = r"(?:(?:the\s+)?(?:vulnerable|affected|victim|target|remote)\s+(?:web\s+)?(?:server|service|process|application|component|host|system))"
_GENERIC_ACTOR = r"(?:the\s+(?:web\s+)?(?:server|service|application|process|component))"
_TARGET_LOCATION = r"(?:on|from|within|of|in)\s+(?:the\s+)?(?:vulnerable|affected|victim|target|remote)\s+(?:web\s+)?(?:server|service|process|application|component|host|system|filesystem)"
_MODAL = r"(?:(?:can|could|may|might|will|would)\s+)?"
_FILE_OBJECT = r"(?:the\s+|a\s+|an\s+|any\s+)?(?:requested\s+|local\s+|arbitrary\s+|sensitive\s+|system\s+|new\s+|temporary\s+){0,3}(?:files?\b|file contents?\b|/[^\s]+)"
_ACTIONS = {
    "file_access": r"(?:(?:reads?|read|opens?|opened|access(?:es|ed)?|retrieves?)\s+" + _FILE_OBJECT
                   + r"|(?:returns?|returned|discloses?|disclosed)\s+(?:the\s+)?(?:contents? of (?:the\s+)?(?:local\s+|arbitrary\s+|requested\s+)?files?|file contents?))",
    "file_write": r"(?:writes?|wrote|creates?|created|overwrites?|overwrote)\s+" + _FILE_OBJECT,
    "process_execution": (
        r"(?:(?:executes?|executed|runs?|ran)\s+(?:the\s+|a\s+|an\s+)?(?:arbitrary\s+|external\s+)?"
        r"(?:operating system commands?|os commands?|shell commands?|external programs?)\b"
        r"|(?:spawns?|spawned|launches?|launched|starts?|started)\s+(?:the\s+|a\s+|an\s+)?(?:new\s+|external\s+)?(?:process|shell|program)\b)"
    ),
}


def _sentences(text):
    # Non spezzare nomi di file, abbreviazioni o versioni sul solo punto.
    return re.split(r"(?<=[.!?])\s+|\n+", text or "")


def _matches(text, patterns):
    for sentence in _sentences(text):
        if _NEGATED.search(sentence):
            # Una subordinata concessiva finale puo' negare una
            # circostanza, senza negare l'operazione principale.
            sentence = re.split(
                r",\s*even\s+(?:when|if)\b",
                sentence,
                maxsplit=1,
                flags=re.I,
            )[0]

            if _NEGATED.search(sentence):
                continue

        if any(re.search(pattern, sentence, re.I)
               for pattern in patterns):
            return True

    return False


def description_support(description, behavior, *, allow_generic_execution=False):
    """Verifica se la descrizione sostiene un'operazione concreta sul bersaglio.

    L'esecuzione di codice generica e' complementare soltanto a un indizio
    concreto di processo in una riproduzione, non a una generica stringa PoC.
    """
    description = re.sub(r"\barbitrary\.\s+files?\b", lambda m: m.group(0).replace(".", ""), description or "", flags=re.I)
    if _matches(description, _CONSEQUENCES.get(behavior, ())):
        return "conseguenza specifica coerente nella descrizione CVE"
    if behavior == "process_execution" and allow_generic_execution and _matches(description, _CODE_EXECUTION):
        return "esecuzione di codice coerente nella descrizione CVE; processo esterno da confermare"
    return ""


def documented_host_claims(text, *, prose=False, offset=0):
    """Cerca operazioni concrete anche se formulate come possibilita'.

    Una frase puo' descrivere l'azione del bersaglio o il suo effetto senza
    usare un'unica formulazione soggetto-verbo. Un soggetto generico richiede
    invece corroborazione esterna. Nei sorgenti codice leggiamo commenti:
    non scambiamo chiamate locali del PoC per eventi del servizio bersaglio.
    """
    claims, seen = [], set()
    fenced = False
    excluded_level = None
    for number, line in enumerate(text.splitlines(), offset + 1):
        if _FENCE.match(line):
            fenced = not fenced
            continue
        if fenced:
            continue
        if prose:
            heading = _HEADING.match(line)
            if heading:
                level, title = len(heading.group(1)), heading.group(2)
                if excluded_level is not None and level <= excluded_level:
                    excluded_level = None
                if excluded_level is None and _SETUP.search(title):
                    excluded_level = level
                continue
            if excluded_level is not None:
                continue
            content = line.strip()
        else:
            comment = _COMMENT.match(line)
            if not comment:
                continue
            content = comment.group(1).strip()
        if not content or content.startswith(("`", "$", ">>>", "<", "{", "|")):
            continue
        for sentence in _sentences(content):
            sentence = sentence.strip()
            if not sentence or len(sentence) > 400 or _NEGATED.search(sentence):
                continue
            for behavior, action in _ACTIONS.items():
                direct = re.search(r"\b" + _ACTOR + r"\s+" + _MODAL + action, sentence, re.I)
                generic = re.search(r"\b" + _GENERIC_ACTOR + r"\s+" + _MODAL + action, sentence, re.I)
                # Anche descrizioni dal punto di vista dell'attore sono
                # pertinenti se specificano l'effetto e il bersaglio.
                located = (re.search(_TARGET_LOCATION, sentence, re.I)
                           and _matches(sentence, _CONSEQUENCES[behavior]))
                if not direct and not generic and not located:
                    continue
                strength = "documented" if direct or located else "contextual"
                key = (behavior, strength)
                if key in seen:
                    continue
                seen.add(key)
                claims.append({
                    "behavior": behavior, "strength": strength, "line": number,
                    "evidence_kind": "documented_host_operation",
                    "reason": (
                        "operazione concreta attribuita al bersaglio dalla fonte"
                        if strength == "documented" else
                        "operazione concreta del servizio descritta; identita' del bersaglio da corroborare"
                    ),
                })
    return claims


def source_claims(text, filename, *, metasploit=False):
    """Stessi criteri per tutte le fonti; file codice letti come commenti.

    Per Metasploit considera anche il campo Description, senza interpretare
    il Ruby. Nessun contenuto operativo e' esportato nella matrice.
    """
    suffix = Path(filename).suffix.lower()
    claims = documented_host_claims(text, prose=suffix in {".txt", ".md"})
    if metasploit:
        description = re.search(r"['\"]Description['\"]\s*=>\s*%q\{(.*?)\}\s*,", text, re.S)
        if description:
            offset = text.count("\n", 0, description.start(1))
            claims.extend(documented_host_claims(description.group(1), prose=True, offset=offset))
    return claims
