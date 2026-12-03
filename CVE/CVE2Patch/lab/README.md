# CVE2Patch — laboratorio di riproducibilità (1.4)

**Scopo:** preparare e verificare ambienti non-kernel, senza eseguire exploit.
Riferimento: incontro tesi7, corpus esplorativo di circa 20 CVE avviabili con
un comando, prima della raccolta di tracce e della valutazione di Falco.

## Installazione e aggiornamento

Copiare la cartella lab/ accanto a sensor_selector/ e cve.ipynb, nella
radice del modulo CVE2Patch. Il repository può essere mantenuto su Windows,
ma i comandi di laboratorio si eseguono nella VM Linux dedicata.

**VM di riferimento:** Ubuntu 26.04.1 LTS, x86_64, kernel 7.0.0-44-generic,
8 GB RAM, 100 GB disco, Docker 29.10.1, Compose 5.8.1, Falco 0.45.2
(modern eBPF). Vulhub commit 9b90d4276f84feed6333286afeb7e1250379a1da.
Ubuntu 24.04 è ammesso dal controllo ma non è ancora validato.
Disabilitare rete bridged, port forwarding, cartelle condivise,
clipboard bidirezionale e drag-and-drop durante gli esperimenti.
Usare NAT solo per preparare pacchetti e immagini; scollegare la rete
esterna prima delle successive prove. Il binding localhost non
sostituisce una VM isolata. Non usare sulla macchina host o in produzione.

Su una nuova VM:

    bash lab/setup.sh --check
    bash lab/setup.sh

Il setup installa solo ciò che manca, controlla le versioni di riferimento
e non aggiorna indiscriminatamente il sistema. Pacchetti non disponibili,
versioni diverse o repository APT incompatibili richiedono revisione.
Non sono fissate tutte le dipendenze di sistema: non è una VM bit-per-bit
identica. Le Guest Additions e il layout tastiera sono manuali.

**Da 1.3 a 1.4:** fermare tutti gli ambienti con il vecchio launcher,
sostituire tutti i file in lab/ con quelli dell'archivio. Non reinstallare
Docker/Falco e non cancellare i risultati. La cartella degli ambienti e
dei risultati resta ~/CVE2Patch-lab (oppure CVE2PATCH_LAB_HOME).
Il checkout Vulhub deve restare al commit fissato e non modificato.

    bash lab/setup.sh --check
    python3 lab/lab.py list
    python3 lab/lab.py summary

Tenere sotto Git i file Python, JSON, CSV del manifest, setup.sh e README
in lab/. NON aggiungere clone Vulhub, immagini Docker, log e risultati
generati alla repository.

## Uso

    sudo -v
    python3 lab/lab.py start CVE-2021-43798
    python3 lab/lab.py status CVE-2021-43798
    python3 lab/lab.py stop CVE-2021-43798

Ripetere start/stop per verificare la ricreazione. Avviare una sola CVE
gestita alla volta. Un progetto già attivo deve essere fermato prima di
un nuovo test. Non usare down -v: i volumi non vengono eliminati.
Un nuovo start dopo stop è una ricreazione dei container, non
necessariamente un reset completo dei dati persistenti.

## Struttura

| File | Responsabilità |
| --- | --- |
| lab.py | CLI, preflight, orchestrazione Compose, audit, riepilogo |
| launcher_support.py | Errori, verifica immagini native, build/mount/opzioni revisionati |
| health_checks.py | Motore unico: HTTP/JSON, TCP/banner, Telnet, PING e versione |
| health_profiles.json | Profili dei soli 18 ambienti avviabili; porte, risposte e versioni |
| lab_config.json | Versioni, commit, eccezioni revisionate e blocchi documentati |
| development_set.csv | 20 casi selezionati, ranking invariato e percorso Vulhub |
| setup.sh | Verifica/installazione idempotente dei prerequisiti |

Le nuove sonde sono dichiarate nei profili; i comandi di versione ammessi
sono enumerati nel modulo health_checks.py, non interpretati come shell
arbitraria. Le sonde HTTP non seguono redirect e non usano proxy. Tutti
i controlli di rete sono loopback; le porte e i servizi devono appartenere
al progetto Compose normalizzato. HTTP 401 e redirect locali sono attesi
nei casi appropriati. I controlli usano retry limitati e timeout espliciti.
Gli output di versione provengono dai log o da comandi di sola lettura
nel container. Si controlla anche che tutti i servizi siano ancora running.
Il setup non contiene né esegue PoC.

## Requisiti di isolamento e compatibilità

Il launcher rifiuta configurazioni con privilegi, accessi all'host,
risorse esterne, driver non previsti, bind non revisionati. Le porte
sono riportate a 127.0.0.1 e il restart automatico è disabilitato.
Le immagini devono essere native linux/amd64; se mancanti si tenta il
pull esplicito, poi si verifica la piattaforma. Non sono ammesse build
implicite o pull automatici durante l'avvio.

- Apache 2.4.49: solo il Dockerfile identificato da SHA-256 e il digest
  del base image approvati; build in contesto temporaneo senza rete
  nei RUN. Non si altera Vulhub.
- ImageMagick e Ghostscript: solo i rispettivi index.php, verificati
  tramite hash, montati in sola lettura (nessuna directory host).
- ActiveMQ: solo il servizio e l'immagine approvati ricevono
  JAVA_TOOL_OPTIONS=-XX:-UseContainerSupport per il crash Java/cgroup v2.
  La JVM non usa più i limiti del container per il dimensionamento
  automatico; l'heap massimo osservato è già configurato a 1 GiB.
  La precedente normalizzazione 1.2 è conservata se riconosciuta.

## Development set e limiti

20 casi: 18 NETWORK e 2 LOCAL. Nessuna sostituzione o nuova selezione.
I 18 profili utilizzabili derivano dagli avvii e controlli manuali del
2-3 dicembre 2026; il nuovo motore non è ancora stato eseguito nella
VM. Due blocchi impediscono deliberatamente il comando start:
- aiohttp, blocked_architecture: il manifest osservato era solo ARM64.
- Polkit, blocked_nested_virtualization: soft lockup nella VM durante
  QEMU (2 GB, tutte le CPU); Falco esterno non vede direttamente il
  kernel ospite interno. Non riprovare nella configurazione di riferimento.
  La CVE resta nel manifest; la revisione richiede un ambiente e una
  strategia di strumentazione separati.

Le verifiche per Webmin (secondo HTTP) e Langflow (HTTP applicativo) non
erano documentate completamente nella conversazione; il redirect
GeoServer è stato osservato come 302 ma la destinazione precisa non è
stata incollata. I relativi profili devono essere confermati nella VM.
Metabase aveva risposto ok al secondo avvio, ma non al primo controllo;
la nuova finestra di retry è estesa. Gli altri controlli automatizzati
sono basati sugli output disponibili. Il nuovo motore deve ancora essere verificato sui 18 ambienti nella VM.

## Risultati

Fuori dal repository: ~/CVE2Patch-lab/managed_results/<CVE-ID>/.
- compose.generated.json: configurazione normalizzata, hash nel run.
- run.json: ultimo tentativo, stato, fase, commit, versioni, identità
  immagini, health check e motivazione di eventuali blocchi/errori.
- history/*.json: tentativi distinti, inclusi quelli falliti.
- compose.v1.json / compose.v1.2.json: migrazioni note, originali preservati.
  Configurazioni inattese non vengono sovrascritte.

summary distingue i blocchi configurati dagli esiti misurati. Gli
application_health_ok precedenti alla 1.4 sono legacy_application_health_ok.
clean=N conta solo i tentativi riusciti dopo ricreazione dei container
con stesso hash Compose, profilo health, commit, kernel e identità immagini.
Non inferisce un secondo avvio da test manuali o vecchie registrazioni.
Un errore dopo l'avvio comporta pulizia quando il progetto è stato creato
nell'esecuzione corrente; i volumi non vengono cancellati.
Si conservano anche eventuali errori di pulizia.

Health check != prova di vulnerabilità != osservabilità Falco.
Non sono ancora state raccolte tracce o misurate detection e falsi positivi.
La prossima fase è confermare gli health check 1.4 nella VM, poi
progettare baseline e raccolta delle tracce in moduli separati.

## Fonti

Fonti: tesi7.txt, development_set.csv, output della VM del 2-3 dicembre
2026. Documentazione ufficiale consultata il 2-3 dicembre 2026:
- https://docs.docker.com/reference/cli/docker/compose/
- https://docs.docker.com/engine/install/ubuntu/
- https://falco.org/docs/concepts/event-sources/kernel/
- https://docs.oracle.com/en/java/javase/11/tools/java.html
- https://www.qemu.org/docs/master/system/introduction.html
- https://docs.kernel.org/admin-guide/lockup-watchdogs.html
- https://www.first.org/cvss/v3.1/user-guide
