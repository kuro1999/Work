"""Inventario tecnico e tassonomia delle capacita' di osservazione di Falco.

L'inventario (dati ufficiali congelati) stabilisce il supporto documentale.
La tassonomia e' una classificazione di ricerca, non una whitelist.
Nessuna di queste informazioni costituisce una prova di detection.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

_INVENTORY_PATH = Path(__file__).with_name("falco_inventory.json")
with _INVENTORY_PATH.open(encoding="utf-8") as file:
    INVENTORY = json.load(file)

EVENTS = INVENTORY["events"]
FIELDS = INVENTORY["fields"]
METADATA = INVENTORY["metadata"]
# Lo snapshot contiene soltanto gli eventi di sistema nel perimetro.
SYSTEM_EVENTS = frozenset(EVENTS)

# Tassonomia semantica. Un evento puo' comparire in diverse famiglie.
# Eventi generici sono classificati per semantica della syscall, non per
# quantita' di parametri effettivamente disponibili in Falco.
CAPABILITIES = {
    "process_execution": ("Esecuzione processi", "execve execveat"),
    "process_lifecycle": ("Ciclo di vita processi",
        "clone clone3 fork vfork exit exit_group procexit wait4 waitid waitpid getpid "
        "getppid gettid getpgrp getpgid setpgid getsid setsid getcpu"),
    "process_interaction": ("Interazione tra processi",
        "ptrace process_vm_readv process_vm_writev process_madvise process_mrelease "
        "pidfd_open pidfd_getfd pidfd_send_signal kcmp kill tkill tgkill signaldeliver "
        "signal sigaction sigaltstack sigpending sigprocmask sigreturn sigsuspend "
        "rt_sigaction rt_sigpending rt_sigprocmask rt_sigqueueinfo rt_sigreturn "
        "rt_sigsuspend rt_sigtimedwait rt_tgsigqueueinfo signalfd signalfd4 sgetmask "
        "ssetmask"),
    "file_access": ("Lettura file", ""),
    "file_write": ("Scrittura file", "creat truncate ftruncate fallocate"),
    "filesystem": ("Operazioni filesystem",
        "open openat openat2 creat open_by_handle_at rename renameat renameat2 unlink "
        "unlinkat mkdir mkdirat rmdir symlink symlinkat link linkat mknod mknodat stat "
        "stat64 lstat lstat64 fstat fstat64 fstatat64 newfstatat statx oldstat "
        "oldlstat oldfstat statfs statfs64 fstatfs fstatfs64 ustat getdents getdents64 "
        "readdir readlink readlinkat name_to_handle_at getcwd chdir fchdir "
        "lookup_dcookie file_getattr file_setattr utime utimes utimensat futimesat "
        "cachestat getxattr lgetxattr fgetxattr listxattr llistxattr flistxattr "
        "setxattr lsetxattr fsetxattr removexattr lremovexattr fremovexattr getxattrat "
        "listxattrat setxattrat removexattrat inotify_init inotify_init1 "
        "inotify_add_watch inotify_rm_watch fanotify_init fanotify_mark fsync "
        "fdatasync sync syncfs sync_file_range sync_file_range2 quotactl quotactl_fd"),
    "file_permissions": ("Permessi e proprietà",
        "chmod fchmod fchmodat fchmodat2 chown fchown fchownat lchown umask access "
        "faccessat faccessat2"),
    "privilege_change": ("Privilegi",
        "setuid setreuid setresuid setfsuid setgid setregid setresgid setfsgid "
        "setgroups capset getuid geteuid getresuid getgid getegid getresgid getgroups "
        "capget seccomp prctl landlock_create_ruleset landlock_add_rule "
        "landlock_restrict_self lsm_get_self_attr lsm_set_self_attr lsm_list_modules "
        "add_key request_key keyctl"),
    "network_activity": ("Rete",
        "socket socketpair socketcall bind connect listen accept accept4 shutdown "
        "getsockname getpeername setsockopt getsockopt send sendto sendmsg sendmmsg "
        "recv recvfrom recvmsg recvmmsg"),
    "memory": ("Memoria",
        "brk mmap mmap2 munmap mprotect mremap remap_file_pages pkey_mprotect "
        "pkey_alloc pkey_free memfd_create memfd_secret map_shadow_stack mseal madvise "
        "mincore mlock mlock2 mlockall munlock munlockall msync get_mempolicy "
        "set_mempolicy set_mempolicy_home_node mbind migrate_pages move_pages "
        "userfaultfd page_fault process_madvise process_mrelease ptrace "
        "process_vm_readv process_vm_writev"),
    "mount_namespace": ("Isolamento",
        "mount umount umount2 pivot_root chroot setns unshare clone clone3 fsopen "
        "fsconfig fsmount fspick open_tree open_tree_attr move_mount mount_setattr "
        "listmount statmount listns"),
    "ipc": ("IPC",
        "pipe pipe2 eventfd eventfd2 ipc msgctl msgget msgsnd msgrcv shmat shmdt "
        "shmget shmctl semop semget semctl semtimedop mq_open mq_unlink mq_timedsend "
        "mq_timedreceive mq_notify mq_getsetattr getpmsg socketpair futex futex_wait "
        "futex_wake futex_waitv futex_requeue flock membarrier"),
    "io_activity": ("I/O e buffer",
        "read write readv writev pread pwrite preadv pwritev preadv2 pwritev2 send "
        "recv sendto recvfrom sendmsg recvmsg sendmmsg recvmmsg splice tee vmsplice "
        "sendfile copy_file_range readahead close close_range dup dup2 dup3 fcntl "
        "ioctl lseek llseek poll ppoll select _newselect pselect6 epoll_create "
        "epoll_create1 epoll_ctl epoll_ctl_old epoll_wait epoll_wait_old epoll_pwait "
        "epoll_pwait2 io_setup io_destroy io_submit io_cancel io_getevents "
        "io_pgetevents io_uring_setup io_uring_enter io_uring_register"),
    "system_operations": ("Operazioni di sistema",
        "bpf init_module finit_module delete_module create_module query_module "
        "get_kernel_syms kexec_load kexec_file_load reboot swapon swapoff iopl ioperm "
        "_sysctl nfsservctl perf_event_open time gettimeofday settimeofday stime "
        "adjtimex clock_adjtime clock_gettime clock_settime clock_getres "
        "clock_nanosleep nanosleep alarm getitimer setitimer timer_create "
        "timer_settime timer_gettime timer_getoverrun timer_delete timerfd "
        "timerfd_create timerfd_gettime timerfd_settime times uname olduname "
        "oldolduname sysinfo sysfs syslog sethostname setdomainname getrandom acct "
        "vhangup fadvise64 prctl arch_prctl personality set_tid_address "
        "get_thread_area set_thread_area get_robust_list set_robust_list modify_ldt "
        "nice getpriority setpriority getrlimit setrlimit prlimit getrusage switch "
        "sched_get_priority_max sched_get_priority_min sched_getaffinity sched_getattr "
        "sched_getparam sched_getscheduler sched_rr_get_interval sched_setaffinity "
        "sched_setattr sched_setparam sched_setscheduler sched_yield ioprio_get "
        "ioprio_set rseq rseq_slice_yield"),
}

_EVENT_FAMILIES = {}
for key, (_, names) in CAPABILITIES.items():
    for event in names.split():
        if event in SYSTEM_EVENTS:
            _EVENT_FAMILIES.setdefault(event, []).append(key)


def capability_label(key):
    if key == "unclassified":
        return "Non classificata"
    return CAPABILITIES[key][0]


def event_families(event, fields=()):
    """Famiglie semantiche di un evento, senza inventare un comportamento.

    read/write valgono anche per socket e pipe. I flag di apertura e
    evt.buffer sono indizi lessicali, non un'interpretazione della regola.
    """
    fields = set(fields)
    keys = list(_EVENT_FAMILIES.get(event, ()))
    if event in {"open", "openat", "openat2", "creat", "open_by_handle_at"}:
        if "evt.is_open_read" in fields:
            keys.append("file_access")
        if "evt.is_open_write" in fields or "evt.is_open_create" in fields:
            keys.append("file_write")
    if fields.intersection({"evt.buffer", "evt.buflen"}) and event_has_buffer(event):
        keys.append("io_activity")
    return tuple(dict.fromkeys(keys)) or ("unclassified",)


def event_has_buffer(event):
    return any(p["type"] == "BYTEBUF" and p["name"] == "data"
               for variant in EVENTS.get(event, {}).get("variants", ())
               for p in variant["params"])


def event_args(event):
    """Nomi degli argomenti documentati, union di entry e exit."""
    return frozenset(p["name"] for variant in EVENTS[event]["variants"]
                     for p in variant["params"])


def event_default(event):
    """Flag documentale; non prova della configurazione del deployment."""
    return all(v["default"] for v in EVENTS[event]["variants"])


def field_info(field):
    """Riconosce i campi base e le forme parametrizzate documentate.

    Il supporto del campo base non garantisce validita' degli indici,
    compatibilita' con ogni evento o disponibilita' durante la raccolta.
    """
    if field in FIELDS:
        return FIELDS[field]
    base = re.sub(r"\[[^\]]*\]", "", field)
    if base != field and base in FIELDS:
        return FIELDS[base]
    for prefix in ("evt.arg.", "evt.rawarg.", "evt.type.is."):
        if field.startswith(prefix):
            return FIELDS.get(prefix[:-1])
    # evt.abspath.src e .dst sono le varianti documentate di evt.abspath.
    if field in ("evt.abspath.src", "evt.abspath.dst"):
        return FIELDS.get("evt.abspath")
    return None


def field_documented(field, events):
    """Controllo documentale, non una validazione completa del filtro.

    Per evt.arg.<nome> e evt.rawarg.<nome> controlla che almeno una
    variante degli eventi candidati esponga davvero l'argomento.
    Non attribuisce il campo a un ramo della condizione.
    """
    info = field_info(field)
    if info is None:
        return False
    if field.startswith("evt.type.is."):
        return field.removeprefix("evt.type.is.") in SYSTEM_EVENTS
    for prefix in ("evt.arg.", "evt.rawarg."):
        if field.startswith(prefix) and events:
            name = field[len(prefix):]
            return any(name in event_args(event) for event in events)
    match = re.fullmatch(r"evt\.arg\[(\d+)\]", field)
    if match and events:
        index = int(match.group(1))
        return any(len(v["params"]) > index for event in events
                   for v in EVENTS[event]["variants"])
    return True


# Mappature conservative per i soli comportamenti oggi estratti dai parser
# documentali. Non trasformiamo automaticamente una descrizione NVD in syscall.
DOCUMENT_MAPPING = {
    "process_execution": (
        "process_execution", ("execve", "execveat"),
        ("proc.name", "proc.pname", "proc.cmdline", "proc.exepath", "evt.failed"),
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


def document_mapping(behavior):
    return DOCUMENT_MAPPING.get(behavior)
