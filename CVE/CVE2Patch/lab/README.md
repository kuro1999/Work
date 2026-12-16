# CVE2Patch — laboratorio di riproducibilità (1.4)

**Scopo:** preparare e verificare ambienti non-kernel, senza eseguire exploit.
Riferimento: incontro tesi7 e successiva estensione del corpus esplorativo
da 20 a 30 CVE, prima della raccolta di tracce e della valutazione di Falco.

**Stato al 16 dicembre 2026:** 30 casi analizzati, 26 ambienti con esito
applicativo positivo riportato (86,7%), 2 bloccati e 2 sospesi.
Le ultime verifiche Linux documentate risalgono all'11 dicembre 2026.
Il launcher mantiene la versione 1.4.

## Installazione e aggiornamento

Copiare la cartella lab/ accanto a sensor_selector/ e cve.ipynb, nella
radice del modulo CVE2Patch. Il repository può essere mantenuto su Windows,
ma i comandi di laboratorio si eseguono nella VM Linux dedicata.

**VM di riferimento:** Ubuntu 26.04.1 LTS, x86_64, kernel 7.0.0-44-generic,
4 vCPU, 8 GB RAM, 100 GB disco, Docker 29.10.1, Compose 5.8.1, Falco 0.45.2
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

Per l'estensione da 20 a 30 casi non è richiesta una reinstallazione
dei prerequisiti. Allineare i file di configurazione e del launcher
dopo le verifiche Linux; mantenere gli ambienti fermi durante l'aggiornamento.

Tenere sotto Git i file Python, JSON, CSV del manifest, il registro dei
casi sospesi, setup.sh e README in lab/. I commit si effettuano su Windows;
la VM è usata per le prove. NON aggiungere clone Vulhub, immagini Docker,
log e risultati generati alla repository.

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
| health_profiles.json | 26 profili applicativi; disponibilità e versioni |
| lab_config.json | Versioni, commit, eccezioni revisionate e blocchi documentati |
| development_set.csv | 28 casi gestiti: 26 con profilo e 2 bloccati; ranking e posizioni originali preservati |
| deferred_environments.csv | 2 casi sospesi (posizioni 28 e 30), motivazione e stato; registro separato dal launcher |
| setup.sh | Verifica/installazione idempotente dei prerequisiti |

Le nuove sonde sono dichiarate nei profili; i comandi di versione ammessi
sono enumerati nel modulo health_checks.py, non interpretati come shell
arbitraria. Le sonde HTTP non seguono redirect e non usano proxy. Tutti
i controlli di rete sono loopback; le porte e i servizi devono appartenere
al progetto Compose normalizzato. HTTP 401 e redirect locali sono attesi
nei casi appropriati. I controlli usano retry limitati e timeout espliciti.
Gli output di versione provengono dai log o da comandi di sola lettura
nel container. Si controlla che i servizi permanenti siano ancora running
e che gli eventuali servizi temporanei riconosciuti siano terminati con
codice di uscita 0. I profili prevedono al massimo 60 tentativi; il retry
si interrompe al primo esito positivo di readiness. Il numero di tentativi
non misura direttamente il tempo totale di avvio.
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
- Rails: build locale revisionata con immagine base fissata per digest;
  nessuna modifica al checkout Vulhub.
- Airflow e Rocket.Chat: distinzione fra servizi permanenti e servizi
  temporanei di inizializzazione; controllo della terminazione corretta.
  Per Airflow sono stati rivisti anche l'ordine di inizializzazione e i
  controlli di salute dei servizi.
- TeamCity: debugging Java remoto disabilitato nella configurazione gestita;
  la porta di debug non è pubblicata. Il checkout originale resta invariato.
- I bind mount di directory non sono autorizzati dalla politica corrente;
  la revisione dei singoli file non viene estesa automaticamente a directory.

## Development set e limiti

30 casi selezionati: 28 NETWORK e 2 LOCAL. I 20 casi iniziali restano nel
corpus; sono stati aggiunti 10 casi senza rinumerare le posizioni originarie.
Il registro operativo e quello dei sospesi, insieme, rappresentano i 30 casi.

| Gruppo | Totale | Esito positivo | Bloccati | Sospesi |
| --- | ---: | ---: | ---: | ---: |
| Selezione iniziale | 20 | 18 | 2 | 0 |
| Estensione | 10 | 8 | 0 | 2 |
| **Totale** | **30** | **26** | **2** | **2** |

### Casi non validati

| Pos. | CVE / prodotto | Stato | Motivazione |
| ---: | --- | --- | --- |
| 2 | CVE-2024-23334 · aiohttp | `blocked_architecture` | Manifest osservato solo ARM64, non compatibile con la VM amd64. |
| 20 | CVE-2021-4034 · Polkit | `blocked_nested_virtualization` | Soft lockup durante QEMU nella VM; Falco esterno non vede direttamente il kernel interno. |
| 28 | CVE-2019-9053 · CMS Made Simple | `installation_required` | Immagine 2.2.9.1 contenente solo l'installer; CMS non installato, versione affetta da confermare. |
| 30 | CVE-2019-11043 · PHP-FPM | `mount_review_required` | Bind mount di directory non supportati dalla politica corrente; ambiente non avviato. |

I primi due blocchi sono configurati nel launcher. Non riprovare Polkit
nella configurazione di riferimento: occorrono ambiente e strumentazione
separati. Gli ultimi due casi sono registrati in `deferred_environments.csv`,
non sono stati aggiunti a `development_set.csv` e non costituiscono stati
riconosciuti dalla CLI. Il comando `list` mostra quindi 28 righe, con
posizioni 28 e 30 assenti; `summary` non aggrega automaticamente i sospesi.
I casi sospesi non sono incompatibilità applicative dimostrate.

### Evidenze dell'estensione (posizioni 21–30)

| Pos. | CVE / prodotto | Evidenza sintetica |
| ---: | --- | --- |
| 21 | CVE-2019-5418 · Ruby on Rails | 5.2.2; build locale revisionata; readiness al 2° tentativo. |
| 22 | CVE-2020-17519 · Apache Flink | 1.11.2; readiness al 3° tentativo. |
| 23 | CVE-2020-11978 · Apache Airflow | 1.10.10; sei servizi permanenti, un inizializzatore; esito positivo al quarto ciclo dopo correzioni di orchestrazione e health check. |
| 24 | CVE-2022-24706 · Apache CouchDB | 3.2.1; versione da JSON; readiness al 2° tentativo. |
| 25 | CVE-2023-27524 · Apache Superset | 2.0.1; readiness al 1° tentativo; versione del pacchetto confermata. |
| 26 | CVE-2023-23752 · Joomla | 4.2.7; installazione automatica dopo disponibilità del DB; readiness 43/60. |
| 27 | CVE-2024-27198 · TeamCity | 2023.11.3; prima sonda di versione fallita, corretta con lettura dei log; secondo ciclo positivo, readiness 49/60. |
| 28 | CVE-2019-9053 · CMS Made Simple | Sospeso: installer presente, applicazione non installata. |
| 29 | CVE-2021-22911 · Rocket.Chat | 3.12.1; readiness 18/60; due servizi permanenti, inizializzatore terminato con codice 0. |
| 30 | CVE-2019-11043 · PHP-FPM | Sospeso: revisione dei mount necessaria, nessun avvio eseguito. |

La maggiore attesa di Joomla, TeamCity e Rocket.Chat è coerente con
l'inizializzazione applicativa. Non sono state effettuate misure di CPU,
RAM e I/O sufficienti per attribuire la lentezza alla VM. Gli errori
transitori durante la readiness non sono fallimenti definitivi se il
profilo raggiunge successivamente l'esito atteso.

### Evidenze dei primi 20 casi

I 18 esiti positivi iniziali derivano dalle verifiche del 2–3 dicembre
2026 e dal riepilogo delle attività successive. I profili sono disponibili,
ma non tutti i log originali sono stati recuperati in questa revisione:
non si attribuisce automaticamente a tutti i 18 un nuovo ciclo completo
con launcher 1.4. In particolare, nel README precedente risultavano
parzialmente documentati i controlli HTTP di Webmin e Langflow e la
destinazione del redirect GeoServer. Metabase aveva risposto al secondo
avvio. Verificare i run originali prima di dichiarare tali dettagli confermati.

Per una consultazione rapida dei 30 casi si rimanda al riepilogo
`CVE2Patch_Evidenze_30_ambienti.pdf` (14 dicembre 2026, documento separato).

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
Si conservano anche eventuali errori di pulizia. Le evidenze possono
contenere credenziali o token: oscurarli prima di condividere estratti,
rapporti o screenshot. Non pubblicare i log integrali.

Il riepilogo di 26 esiti positivi è il bilancio delle attività documentate,
non il risultato di una nuova esecuzione di `summary`. La replica Windows
è stata confermata fino a TeamCity; quella di Rocket.Chat e il registro
finale dei sospesi sono stati predisposti, ma non ne è disponibile una
conferma conclusiva. Prima del commit finale verificare l'allineamento
dei manifest e il diff dei file versionati.

Health check != prova di vulnerabilità != osservabilità Falco.
Non sono ancora state raccolte tracce o misurate detection e falsi positivi.
La prossima fase è consolidare le evidenze mancanti, verificare la
ripetibilità dei cicli con configurazione invariata e definire in moduli
separati i criteri di validazione successivi e la raccolta di baseline e
tracce. Un ambiente funzionante non dimostra che la CVE sia riproducibile
né che Falco possa rilevarla.

## Fonti

Fonti: README precedente, tesi7.txt, dati del development set e output
della VM del 2–3 e dell'11 dicembre 2026 riportati nelle conversazioni
di progetto; log di TeamCity e Rocket.Chat dell'11 dicembre; riepilogo
`CVE2Patch_Evidenze_30_ambienti.pdf` del 14 dicembre 2026. La revisione
del 16 dicembre aggiorna la documentazione, senza eseguire nuovi test
o consultare nuove fonti online.

Documentazione ufficiale riportata nel README precedente, consultata
il 2–3 dicembre 2026:
- https://docs.docker.com/reference/cli/docker/compose/
- https://docs.docker.com/engine/install/ubuntu/
- https://falco.org/docs/concepts/event-sources/kernel/
- https://docs.oracle.com/en/java/javase/11/tools/java.html
- https://www.qemu.org/docs/master/system/introduction.html
- https://docs.kernel.org/admin-guide/lockup-watchdogs.html
- https://www.first.org/cvss/v3.1/user-guide

Per CMS Made Simple: README Vulhub al commit fissato e scheda NVD
(https://nvd.nist.gov/vuln/detail/cve-2019-9053), consultati nella
precedente analisi dell'11 dicembre 2026. Le indicazioni sulle versioni
non erano concordanti; non si assume confermata la versione affetta.
