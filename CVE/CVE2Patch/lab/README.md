# CVE2Patch — laboratorio ambienti (fase 1)

Scopo: avviare, verificare e fermare gli ambienti del development set non-kernel.
Non riprodurre le vulnerabilità, non eseguire PoC e non valutare la copertura di Falco.
Riferimento: incontro tesi7, passaggi sul corpus di circa 20 ambienti avviabili con un comando.
Questo modulo è indipendente da `cve.ipynb` e `sensor_selector/`.

## Dove inserirlo

Copiare la cartella `lab/` accanto a `sensor_selector/` e `cve.ipynb`, NON nella
cartella interna omonima che contiene i dataset. Tutti i comandi sotto sono
eseguiti dalla radice di quel modulo CVE2Patch, nella VM Ubuntu.

## 1. Prerequisiti e setup

Usare una VM dedicata Ubuntu x86_64 (riferimento: 26.04.1 LTS, kernel
7.0.0-44-generic). Ubuntu 24.04 è ammesso dal controllo ma non validato.
Indicativamente 8 GB RAM, 100 GB disco dinamico. La creazione della VM,
le Guest Additions e il layout tastiera sono manuali.

Disabilitare schede bridged, port forwarding, cartelle condivise, clipboard
bidirezionale e drag-and-drop durante gli esperimenti. Per scaricare pacchetti
e immagini usare NAT senza port forwarding; per le successive prove, dopo
aver scaricato le risorse necessarie, scollegare la rete esterna della VM.
Il binding a localhost non sostituisce una VM isolata.
Non usare questa procedura sull'host di lavoro o su servizi di produzione.
Non eseguire come root: lo script chiede sudo solo ove necessario.

```bash
bash lab/setup.sh --check
bash lab/setup.sh
```

Il primo comando verifica, senza installare nulla. Il secondo installa solo
componenti mancanti, attiva servizi mancanti/inattivi, riutilizza il clone Vulhub
se corrisponde al commit fissato e non esegue aggiornamenti generali.
Docker 29.10.1, Compose 5.8.1 e Falco 0.45.2 sono le versioni di riferimento.
Versioni diverse o non disponibili in APT causano uno stop esplicito, non
un downgrade o un fallback automatico. Il kernel e la release esatta sono
riferimenti, non vengono cambiati. Configurazioni e dipendenze di sistema
non sono tutte fissate a livello di pacchetto: non si garantisce una VM
bit-per-bit identica. Su un'installazione con repository APT preesistenti
in conflitto occorre revisarli prima, senza disinstallare automaticamente
componenti. I pacchetti di riferimento devono essere ancora disponibili.

Default: `~/CVE2Patch-lab`, già usato nella VM originale. Per un laboratorio
separato è possibile definire la variabile `CVE2PATCH_LAB_HOME` (usare lo stesso
valore per setup e launcher). Il repository Vulhub è fissato al commit
`9b90d4276f84feed6333286afeb7e1250379a1da`. Un clone esistente diverso o
con modifiche tracciate non viene resettato. I risultati precedenti non vengono toccati.

## 2. Avvio, arresto e verifica

Aggiornamento launcher 1.3: sostituire i file della cartella `lab/` con
quelli di questo archivio. Il setup e le 20 CVE rimangono invariati:
nessun reinstall di Docker/Falco e nessuna modifica al notebook.
Verificare che gli ambienti precedenti siano spenti.

```bash
bash lab/setup.sh --check
python3 lab/lab.py list
python3 lab/lab.py summary
```

Per esempio, per Apache, già verificato manualmente:

```bash
python3 lab/lab.py start CVE-2021-41773
python3 lab/lab.py status CVE-2021-41773
python3 lab/lab.py stop CVE-2021-41773
```

Ripetere start/stop per verificare la ricreazione. `start` prepara l'immagine
nativa linux/amd64, controlla il suo identificativo, normalizza Compose e
avvia con pull automatico e build implicita disabilitati. Gli ambienti con
architettura incompatibile o disponibilità insufficiente vengono registrati.
Se manca un'immagine nativa, tenta il download esplicitamente AMD64; distingue
un'incompatibilità confermata da un errore generico di registry/rete.

Le build locali sono ammesse solo tramite allowlist `reviewed_builds` in
`lab_config.json`. Per Apache l'approvazione riguarda solo il Dockerfile
visto nel terminale, verificato con SHA-256, e l'immagine base con il digest
osservato nel pull originale. Una copia temporanea usa il digest esplicito
e la build avviene senza rete nei RUN e senza contesto aggiuntivo; il
Dockerfile e il checkout Vulhub non sono modificati.
La preparazione viene rieseguita anche ai successivi avvii (la cache Docker
può evitare la ripetizione del lavoro). Il tag locale gestito è distinto
dall'immagine manuale precedente. Non vengono autorizzate altre build
per analogia: occorre approvare esplicitamente i Dockerfile dopo revisione.

Montaggi file verificati: la allowlist `reviewed_mounts` consente esclusivamente
il file `index.php` dell'ambiente ImageMagick, con SHA-256 e destinazione
verificati. Rifiuta symlink, directory, file alterati, opzioni aggiuntive e
altri bind mount. Imposta il singolo file in sola lettura e
`create_host_path: false`, senza modificare il file Vulhub originale.
Il record contiene l'evidenza del montaggio autorizzato.

Compatibilità ActiveMQ (CVE-2023-46604): Java 11.0.16 nell'immagine originale
`vulhub/activemq:5.17.3` si arrestava nella gestione dei cgroups v2 della VM.
Il workaround verificato manualmente il 3 dicembre 2026 imposta
`JAVA_TOOL_OPTIONS=-XX:-UseContainerSupport` solo per il servizio activemq.
La scelta è esplicita in `reviewed_runtime_options`: non altera il checkout,
gli altri servizi, le porte o i cgroups dell'host. La JVM non usa più i
limiti dei container per il dimensionamento automatico delle risorse; il
log originale conferma un heap massimo configurato esplicitamente a 1 GiB.
Il parametro e la sua motivazione sono registrati nel run.json. Il launcher
non sovrascrive un valore JAVA_TOOL_OPTIONS diverso da quello approvato.
La vecchia configurazione generata è migrata solo se coincide esattamente
con la normalizzazione 1.2 senza questa opzione, e conservata in
`compose.v1.2.json`. Prima di usare la nuova versione, fermare l'avvio
manuale con `python3 lab/lab.py stop CVE-2023-46604`.
L'override temporaneo usato per il test non è più necessario.

Il launcher mantiene porte su `127.0.0.1`, rifiuta configurazioni con
accesso non previsto all'host, risorse esterne e privilegi aggiuntivi.
Non rimuove volumi con `down -v`. Non avvia due diverse CVE gestite
contemporaneamente. Eseguire esclusivamente nella VM isolata.
In caso di errore dopo l'avvio, prova a fermare il progetto se creato
nell'esecuzione corrente e registra l'esito della pulizia.

Controlli applicativi (nessuna riproduzione della vulnerabilità):
il launcher usa curl con timeout e senza proxy, stampa ogni tentativo
e interrompe il controllo versione dopo 12 secondi. Il comando versione
unisce stdout e stderr e usa sudo non interattivo per evitare attese
invisibili; Compose exec usa anche --interactive=false e input chiuso. autenticarsi con `sudo -v` prima di avviare se necessario.
Un'interruzione da tastiera viene registrata quando possibile.

| CVE | Controllo |
|---|---|
| CVE-2021-43798 (Grafana) | HTTP 200, versione 8.2.6 e database ok nel JSON health |
| CVE-2025-30208 (Vite) | HTTP 200 sulla root, versione 6.2.2 dai log |
| CVE-2021-41773 (Apache) | HTTP 200 sulla root, versione 2.4.49 da httpd -v |
| CVE-2022-44268 (ImageMagick) | HTTP 200 sulla root, versione 7.1.0-49 da convert -version |
| CVE-2023-46604 (ActiveMQ) | HTTP 401 sulla root, connessione TCP locale 61616, versione 5.17.3 e broker started dai log |
| Altri | Nessun controllo applicativo ancora definito |

Le CVE non ancora configurate possono risultare
`containers_started_application_check_pending`: running/healthy per
Compose non equivale a verifica applicativa. Per aiohttp la variante
osservata era ARM64; il launcher tenta la variante nativa e registra
`blocked_architecture` se Docker conferma l'incompatibilità.
Polkit resta in revisione manuale. Un esito negativo non esclude una CVE.

## 3. Evidenza, storico e riepilogo

Risultati fuori dal repository:
`~/CVE2Patch-lab/managed_results/<CVE-ID>/`.

- `compose.generated.json`: configurazione Compose normalizzata e isolata.
- `run.json`: esito dell'ultimo tentativo (anche se non è stato avviato
  alcun container), timestamp UTC, commit, versioni, identificativi e
  digest disponibili delle immagini, verifica di salute, hash regole Falco,
  fase ed eventuale errore. Un'immagine locale può non avere RepoDigests;
  il suo identificativo viene comunque registrato.
- `history/*.json`: registrazione distinta di ogni nuovo tentativo.
- `compose.v1.json` e `history/legacy-v1.json`: backup della configurazione
  precedente e dell'ultimo esito v1, quando migrabili. Per ActiveMQ
  viene mantenuto anche `compose.v1.2.json`, se presente la configurazione precedente. Le configurazioni
  inattese non vengono sovrascritte. I tentativi non registrati dalla
  versione precedente non sono recuperabili automaticamente.
- `development_set.csv`: manifest operativo derivato dal development set
  già selezionato. Nessun nuovo ranking. 20 casi: 18 NETWORK, 2 LOCAL.

`summary` riassume gli ultimi tentativi registrati, non certifica la
riproducibilità in due avvii distinti né l'osservabilità della vulnerabilità.
Lo stato manuale storico di Vite e Apache non viene inventato come esito
automatico: occorre ripetere il test con questa versione.
L'hash di Compose e gli identificativi delle immagini consentono
confronti successivi; salvo il base digest di Apache gli altri tag non
sono ancora pinning completo. `status` mostra stato live dei container
(se presenti) e ultimo record, anche per tentativi bloccati.

Situazione osservata sulla VM prima di questo aggiornamento:
Grafana due avvii automatici e health ok; Vite due avvii e controllo
HTTP manuale; Apache build e un avvio manuali con HTTP e versione ok;
aiohttp variante ARM64 incompatibile. Il supporto attuale alle build, il setup e la correzione non interattiva sono
stati provati sulla VM. Il montaggio ImageMagick e il relativo health check
sono stati verificati con Docker. ActiveMQ è stato avviato manualmente con
l'opzione JVM e ha risposto HTTP 401, confermando dai log la versione 5.17.3.
Il nuovo automatismo ActiveMQ richiede ancora verifica nella VM.
28 test offline passati.

## 4. Test offline

Dalla radice del progetto:

```bash
bash -n lab/setup.sh
python3 -m unittest discover -s lab -p 'test_lab.py' -v
```

Non servono Docker, Falco o librerie Python aggiuntive per i test offline.
Quando la fase ambiente è completata, aggiungere moduli separati per
baseline, raccolta log/tracce e analisi dei sensori. Nessun codice di
exploit è incluso.

## Fonti

Consultazione documentazione ufficiale: 2–3 dicembre 2026.

- Docker Engine Ubuntu: https://docs.docker.com/engine/install/ubuntu/
- Docker Compose config: https://docs.docker.com/reference/cli/docker/compose/config/
- Docker Compose up: https://docs.docker.com/reference/cli/docker/compose/up/
- Docker Compose volumes: https://docs.docker.com/reference/compose-file/services/#volumes
- Docker image inspect: https://docs.docker.com/reference/cli/docker/image/inspect/
- Docker image pull: https://docs.docker.com/reference/cli/docker/image/pull/
- Docker build: https://docs.docker.com/reference/cli/docker/buildx/build/
- Falco pacchetti: https://falco.org/docs/setup/packages/
- Vulhub: https://github.com/vulhub/vulhub
- Dati locali: tesi7.txt, development_set.csv, output terminale della VM
  originale (commit, versioni, verifica Grafana).

- Java 11, opzione UseContainerSupport: https://docs.oracle.com/en/java/javase/11/tools/java.html (3 dicembre 2026).
