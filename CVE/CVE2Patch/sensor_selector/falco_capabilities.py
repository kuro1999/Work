"""Catalogo preliminare delle capacita' della sorgente syscall di Falco.

Non e' un elenco esaustivo delle syscall supportate e non dimostra che un
evento sia acquisito nel deployment reale. Fonti ufficiali (01/12/2026):
https://falco.org/docs/reference/rules/supported-events/
https://falco.org/docs/reference/rules/supported-fields/
https://falco.org/docs/concepts/event-sources/kernel/tuning/
"""
from __future__ import annotations

# I campi sono esempi utilizzabili per gli eventi associati: non si assume
# che tutti siano valorizzati su ogni evento della famiglia.
CAPABILITIES = {
    "process_execution": {
        "label": "esecuzione processi",
        "events": ("execve", "execveat"),
        "fields": ("proc.name", "proc.pname", "proc.cmdline", "proc.exepath", "evt.failed"),
        "note": "La RCE non implica necessariamente la creazione di un processo.",
    },
    "process_lifecycle": {
        "label": "ciclo di vita processi",
        "events": ("clone", "clone3", "fork", "vfork"),
        "fields": ("proc.name", "proc.pid", "proc.ppid", "evt.failed"),
        "note": "La creazione di un processo non dimostra da sola un attacco.",
    },
    "file_activity": {
        "label": "apertura file",
        "events": ("open", "openat", "openat2"),
        "fields": ("fd.name", "proc.name", "evt.failed"),
        "note": "Verificare il tipo di apertura e il processo bersaglio.",
    },
    "file_access": {
        "label": "accesso file",
        "events": ("open", "openat", "openat2", "read", "readv", "pread"),
        "fields": ("fd.name", "proc.name", "evt.failed"),
        "note": "Il solo percorso in un payload non prova la lettura del file.",
    },
    "file_write": {
        "label": "scrittura file",
        "events": ("open", "openat", "openat2", "write", "writev", "pwrite"),
        "fields": ("fd.name", "proc.name", "evt.failed"),
        "note": "Un'apertura in scrittura non dimostra che i dati siano stati scritti.",
    },
    "file_change": {
        "label": "modifica percorsi filesystem",
        "events": ("rename", "renameat", "renameat2", "unlink", "unlinkat",
                   "mkdir", "mkdirat", "rmdir", "symlink", "symlinkat"),
        "fields": ("fs.path.name", "fs.path.source", "fs.path.target", "proc.name", "evt.failed"),
        "note": "I campi del percorso dipendono dalla syscall specifica.",
    },
    "privilege_change": {
        "label": "operazioni su credenziali e capability",
        "events": ("setuid", "setreuid", "setresuid", "setgid", "setregid",
                   "setresgid", "capset"),
        "fields": ("user.uid", "user.loginuid", "group.gid", "evt.args", "evt.failed"),
        "note": "Non equivale a osservare ogni modifica interna delle credenziali kernel.",
    },
    "network_activity": {
        "label": "attivita' socket",
        "events": ("socket", "connect", "accept", "accept4", "bind", "listen"),
        "fields": ("fd.rip", "fd.rport", "fd.l4proto", "proc.name", "evt.failed"),
        "note": "Le informazioni di endpoint dipendono dall'evento; non sono un parser HTTP.",
    },
    "io_activity": {
        "label": "operazioni I/O",
        "events": ("read", "write", "readv", "writev", "pread", "pwrite",
                   "recvfrom", "sendto", "recvmsg", "sendmsg"),
        "fields": ("fd.name", "fd.type", "proc.name", "evt.failed"),
        "note": "La natura del descrittore distingue file, socket e altri canali.",
    },
    "buffer_content": {
        "label": "contenuto buffer I/O",
        "events": ("read", "write", "readv", "writev", "recvfrom", "sendto",
                   "recvmsg", "sendmsg"),
        "fields": ("evt.buffer", "evt.buflen", "fd.name", "proc.name"),
        "note": "Disponibilita' e lunghezza dei buffer dipendono da evento e configurazione.",
    },
}

# Per una fonte documentale scegliamo solo le capacita' giustificate dai
# comportamenti effettivamente estratti. Non convertiamo RCE generica in execve.
CATALOG_EVENTS = frozenset(event for cap in CAPABILITIES.values() for event in cap["events"])

# Un solo record per comportamento documentale estratto.
DOCUMENT_MAPPING = {
    "process_execution": (
        "process_execution", CAPABILITIES["process_execution"]["events"],
        CAPABILITIES["process_execution"]["fields"],
    ),
    "file_access": (
        "file_access", ("open", "openat", "openat2"),
        ("fd.name", "proc.name", "evt.is_open_read", "evt.failed"),
    ),
}

BEHAVIOR_LABELS = {
    "command_execution": "esecuzione comandi",
    "code_execution_generic": "esecuzione codice generica",
    "file_write": "scrittura file",
    "file_access": "accesso file",
    "privilege_escalation": "escalation privilegi",
    "authentication_bypass": "bypass autenticazione",
    "process_execution": "esecuzione processo esterno",
}


def capability_label(key):
    return CAPABILITIES[key]["label"]


def document_mapping(behavior):
    """Ipotesi di evento e campo; non un'osservazione sperimentale."""
    mapping = DOCUMENT_MAPPING.get(behavior)
    if mapping is None:
        return (), (), ()
    key, events, fields = mapping
    return (key,), events, fields


def rule_capabilities(events, fields):
    """Classifica gli eventi estratti da una condizione Falco.

    Un'apertura senza indicazioni sulla direzione resta generica; un evento
    di I/O non implica automaticamente che il contenuto del buffer sia letto.
    """
    events = set(events)
    fields = set(fields)
    result = []
    opens = events.intersection(CAPABILITIES["file_activity"]["events"])
    if opens:
        if "evt.is_open_read" in fields:
            result.append("file_access")
        if "evt.is_open_write" in fields:
            result.append("file_write")
        if not {"evt.is_open_read", "evt.is_open_write"} & fields:
            result.append("file_activity")

    for key in ("process_execution", "process_lifecycle", "file_change",
                "privilege_change", "network_activity", "io_activity"):
        if events.intersection(CAPABILITIES[key]["events"]):
            result.append(key)

    # Read/write su socket non dimostrano accesso filesystem.
    # Per I/O generico e' necessaria evidenza documentale separata.
    if events.intersection({"read", "readv", "pread", "write", "writev", "pwrite"}):
        if fields.intersection({"evt.buffer", "evt.buflen"}):
            result.append("buffer_content")
    if events.intersection(CAPABILITIES["buffer_content"]["events"]) and "evt.buffer" in fields:
        result.append("buffer_content")
    return tuple(dict.fromkeys(result))
