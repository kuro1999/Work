"""Classificazione documentale di debolezze e conseguenze.

Le etichette CWE sono una traduzione sintetica e locale, non una nuova
assegnazione CWE. I codici sconosciuti rimangono tali. Le descrizioni non
vengono usate per dedurre automaticamente l'esecuzione di una syscall.
"""
from __future__ import annotations

import re
from .utils import csv_items, uniq

# Etichette sintetiche dei codici presenti nel pool, non un catalogo CWE completo.
CWE_LABELS = {
    "CWE-20": "Validazione impropria dell'input",
    "CWE-22": "Path traversal",
    "CWE-27": "Path traversal relativo",
    "CWE-44": "Equivalenza dei percorsi",
    "CWE-74": "Injection",
    "CWE-75": "Gestione impropria di elementi speciali",
    "CWE-77": "Command injection",
    "CWE-78": "OS command injection",
    "CWE-79": "Cross-site scripting",
    "CWE-88": "Argument injection",
    "CWE-89": "SQL injection",
    "CWE-94": "Code injection",
    "CWE-95": "Valutazione dinamica non sicura",
    "CWE-120": "Buffer overflow",
    "CWE-125": "Lettura fuori limite",
    "CWE-144": "Neutralizzazione impropria dei delimitatori di riga",
    "CWE-190": "Integer overflow",
    "CWE-200": "Esposizione di informazioni",
    "CWE-284": "Controllo degli accessi improprio",
    "CWE-285": "Autorizzazione impropria",
    "CWE-288": "Bypass autenticazione tramite percorso alternativo",
    "CWE-306": "Autenticazione mancante",
    "CWE-307": "Limitazione insufficiente dei tentativi di autenticazione",
    "CWE-400": "Consumo incontrollato di risorse",
    "CWE-502": "Deserializzazione non sicura",
    "CWE-551": "Autorizzazione prima della normalizzazione",
    "CWE-552": "File o directory accessibili a soggetti esterni",
    "CWE-653": "Isolamento improprio",
    "CWE-706": "Risoluzione impropria di nomi o riferimenti",
    "CWE-754": "Verifica impropria di condizioni insolite",
    "CWE-755": "Gestione impropria delle condizioni eccezionali",
    "CWE-787": "Scrittura fuori limite",
    "CWE-862": "Autorizzazione mancante",
    "CWE-863": "Autorizzazione impropria",
    "CWE-913": "Controllo improprio di risorse codice dinamiche",
    "CWE-917": "Expression language injection",
    "CWE-918": "Server-side request forgery",
    "CWE-1188": "Inizializzazione con default insicuri",
    "CWE-1321": "Prototype pollution",
}

# Solo meccanismi esplicitamente nominati nella descrizione.
WEAKNESS_PATTERNS = {
    "Path traversal": r"\b(?:path|directory) traversal\b",
    "OS command injection": r"\b(?:os |operating system |shell )?command injection\b|\bshell injection\b",
    "SQL injection": r"\bsql injection\b",
    "NoSQL injection": r"\bnosql injection\b",
    "Code injection": r"\bcode injection\b",
    "Template injection": r"\b(?:server[- ]side )?template injection\b",
    "Expression language injection": r"\b(?:expression language|ognl|spel|javael|el) injection\b|\bunsafely evaluat(?:e|es|ing) [^.]{0,80} as xpath expressions\b",
    "Deserializzazione non sicura": r"\b(?:unsafe|insecure) deseriali[sz]ation\b|\bdeseriali[sz]ation of untrusted data\b|\bunsafely deseriali[sz]es\b",
    "Prototype pollution": r"\bprototype pollution\b",
    "Cross-site scripting": r"\bcross[- ]site scripting\b|\bxss\b",
    "Buffer overflow": r"\bbuffer overflow\b",
    "Server-side request forgery": r"\bserver[- ]side request forgery\b|\bssrf\b",
    "Bypass autenticazione": r"\bauthentication bypass\b|\bbypass(?:es|ing)? (?:the )?authentication\b",
    "Autorizzazione impropria": r"\bauthori[sz]ation bypass\b|\bbypass(?:es|ing)? (?:the )?authori[sz]ation\b|\bimproper authori[sz]ation\b",
    "Controllo degli accessi improprio": r"\bimproper access (?:control|check)\b",
    "Sandbox escape": r"\bsandbox escape\b|\bescape(?:s|d|ing)? (?:from )?(?:the )?sandbox\b",
}

# Conseguenze distinte dai CWE e dalle famiglie di osservazione.
ATTACK_PATTERNS = {
    "Esecuzione comandi": (
        r"\b(?:os |operating system |shell )?command injection\b",
        r"\b(?:remote|arbitrary|os|operating system|shell) command execution\b",
        r"\b(?:execute|executing|execution of|run) (?:arbitrary |malicious |external |operating system |system |os |shell )+commands?\b",
    ),
    "Esecuzione codice": (
        r"\b(?:arbitrary|remote) code execution\b", r"\brce\b",
        r"\b(?:execute|executing|execution of|run) (?:arbitrary |malicious |attacker[- ]controlled )+(?:[a-z]+\s+){0,2}code\b",
        r"\barbitrary (?:javascript|python|java|ruby|php) execution\b",
    ),
    "Accesso non autorizzato a file": (
        r"\b(?:arbitrary|local|sensitive|system|remote) file (?:read|access|disclosure|inclusion)\b",
        r"\b(?:read|access|retrieve|disclose)(?:s|ing)? (?:the )?(?:contents? of )?(?:any |arbitrary |local |sensitive |system |remote )+files?\b",
        r"\baccess to (?:any |arbitrary |local |sensitive |system |remote )+files?\b",
        r"\bfile content(?:s)? disclosure\b",
        r"\bcontents? of (?:an? )?arbitrary\s*\.?\s*files?\b",
        r"\breturn(?:ing|s)? arbitrary files?\b",
        r"\bmap urls? to files? outside\b",
        r"\b(?:read|access) (?:protected |restricted )files?\b",
    ),
    "Scrittura non autorizzata di file": (
        r"\barbitrary file (?:write|creation|overwrite|upload)\b",
        r"\b(?:write|create|overwrite|upload) (?:any |arbitrary |malicious |local |sensitive |system )+files?\b",
    ),
    "Escalation dei privilegi": (
        r"\bprivilege escalation\b", r"\bescalat(?:e|ing|ion of) (?:\w+ )?privileges\b",
        r"\b(?:gain|obtain) (?:root|admin|administrative|elevated) (?:privileges|access|rights)\b",
        r"\b(?:execute|run) arbitrary commands as root\b",
    ),
    "Bypass autenticazione": (
        r"\bauthentication bypass\b", r"\bbypass(?:es|ing)? (?:the )?authentication\b",
        r"\b(?:log|sign) in without (?:a )?(?:password|authentication)\b",
    ),
    "Bypass autorizzazione": (
        r"\bauthori[sz]ation bypass\b", r"\bbypass(?:es|ing)? (?:the )?authori[sz]ation\b",
        r"\bbypass(?:es|ing)? (?:some |the )?security (?:constraints|restrictions|checks)\b",
    ),
    "Accesso non autorizzato": (
        r"\bunauthori[sz]ed access\b", r"\baccess (?:to )?protected resources\b",
    ),
    "Divulgazione di informazioni": (
        r"\binformation disclosure\b", r"\b(?:disclose|leak|expose) (?:sensitive|confidential) (?:data|information)\b",
    ),
    "Esecuzione di script nel client": (
        r"\bcross[- ]site scripting\b", r"\bxss\b",
    ),
    "Denial of service": (
        r"\bdenial[- ]of[- ]service\b", r"\bresource exhaustion\b",
    ),
    "Uscita dalla sandbox": (
        r"\bsandbox escape\b", r"\bescape(?:s|d|ing)? (?:from )?(?:the )?sandbox\b",
    ),
    "Richieste lato server non autorizzate": (
        r"\bserver[- ]side request forgery\b", r"\bssrf\b",
    ),
}

_COMPILED_WEAKNESSES = [(label, re.compile(p, re.I)) for label, p in WEAKNESS_PATTERNS.items()]
_COMPILED_ATTACKS = [(label, tuple(re.compile(p, re.I) for p in patterns))
                    for label, patterns in ATTACK_PATTERNS.items()]

OPERATION_ATTACKS = {
    "process_execution": "Esecuzione processi esterni",
    "file_access": "Accesso a file",
    "file_write": "Scrittura di file",
}


def vulnerability_types(row):
    """Preserva tutti i CWE effettivi e aggiunge meccanismi espliciti del testo."""
    codes = csv_items(row.get("cwe", ""), "cwe")
    actual = [c for c in codes if re.fullmatch(r"CWE-\d+", c, re.I)]
    by_label = {}
    for c in actual:
        c = c.upper()
        label = CWE_LABELS.get(c, "Debolezza non etichettata localmente")
        by_label.setdefault(label, []).append(c)
    result = [f"{label} ({', '.join(uniq(codes))})" for label, codes in by_label.items()]
    description = " ".join((row.get("description") or "").split())
    result.extend(label for label, regex in _COMPILED_WEAKNESSES
                  if label not in by_label and regex.search(description))
    if not result:
        result.append("Non determinata" + (f" ({', '.join(codes)})" if codes else ""))
    return uniq(result)


def attack_types(description):
    """Classifica le conseguenze nominate nel testo, non l'arsenale Falco."""
    return [label for label, patterns in _COMPILED_ATTACKS
            if any(pattern.search(description or "") for pattern in patterns)]
