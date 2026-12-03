# CVE2Patch — Collection 0.1

Modulo indipendente da `lab/` 1.4 per raccogliere tracce sperimentali, in
accordo con tesi7 e con lo Study Plan del 5 novembre 2026.
Automatizza l'acquisizione, **non** la riproduzione delle vulnerabilità,
la verifica dell'effetto o l'interpretazione delle tracce.

## 1. Installazione e requisiti

Estrarre `collection/` accanto a `lab/` nella radice di CVE2Patch.
Non sostituire né modificare i file del laboratorio.

Usare esclusivamente la VM Linux x86_64 dedicata, con rete esterna scollegata
durante gli esperimenti, senza rete bridged, forwarding, cartelle condivise
o altri collegamenti all'host. Usare dati sintetici. Tutti gli ambienti
gestiti devono avere porte pubblicate su loopback. Il flag
`--isolated-lab` è la conferma dell'operatore, non una prova di isolamento.

Prerequisiti: Python 3.10+, Docker Compose, Falco (servizio
`falco-modern-bpf.service` secondo lab_config.json), Sysdig open source con
supporto `--modern-bpf`, GNU timeout, prlimit (util-linux), sudo e systemd.
Il codice usa soltanto la libreria standard Python. Non installa pacchetti,
non modifica i driver, non modifica le regole e non cambia l'ambiente.
Verificare una distribuzione Sysdig compatibile con il kernel e la versione
delle librerie: il pacchetto della distribuzione potrebbe essere troppo
vecchio. Non sostituire automaticamente una versione del laboratorio.

Dalla radice del progetto, come utente normale:
```bash
sudo -v
bash lab/setup.sh --check
python3 collection/collect.py check
python3 collection/collect.py smoke --isolated-lab
```

`check` verifica strumenti e opzioni; `smoke` effettua una cattura breve
senza interazioni con CVE, la decodifica offline e verifica che l'invocazione
del servizio Falco non sia cambiata. Le evidenze diagnostiche restano in
`experiments/diagnostics/`. Il test non dimostra l'assenza di eventi
persi né la compatibilità del replay con Falco: va verificato separatamente.
Se il collector non funziona, correggere la configurazione prima di
procedere; non sostituire una cattura SCAP con il solo journal.
Non eseguire lo script con sudo: solo i comandi locali di acquisizione
strettamente necessari usano sudo -n.

## 2. Un esperimento

Esempio basato sulla prima CVE del development set. I comandi qui sotto
gestiscono esclusivamente avvio del lab già esistente e telemetria;
non contengono PoC o comandi di exploit.

### Terminale A: ambiente e acquisizione

```bash
sudo -v
CVE=CVE-2021-43798
python3 lab/lab.py start "$CVE"
python3 collection/collect.py init "$CVE" \
  --initial-state "Descrivere lo stato iniziale effettivamente verificato" \
  --isolated-lab
```

Copiare l'identificativo RUN_ID stampato dal comando nella variabile
`RUN_ID` in entrambi i terminali. Usare l'ID reale, non la parola RUN_ID.

```bash
RUN_ID='ID_STAMPATO_DA_INIT'
python3 collection/collect.py capture "$CVE" "$RUN_ID" idle --seconds 60 --isolated-lab
python3 collection/collect.py capture "$CVE" "$RUN_ID" benign --seconds 60 --isolated-lab
```

Attendere CAPTURE OPEN; per la baseline idle non svolgere attività
deliberata, per quella benign usare l'altro terminale. Le finestre hanno
durata limitata; il messaggio indica che il file di cattura ha iniziato a
ricevere dati, non garantisce di avere esattamente tutti i secondi restanti.
Se l'azione o i marcatori non rientrano nella finestra, il risultato è
incompleto. Usare una durata più ampia nella successiva ripetizione.

### Terminale B: marcatori della baseline benigna

```bash
CVE=CVE-2021-43798
RUN_ID='ID_STAMPATO_DA_INIT'
python3 collection/collect.py mark "$CVE" "$RUN_ID" benign action_start
# Svolgere manualmente il normale workload precedentemente definito.
python3 collection/collect.py mark "$CVE" "$RUN_ID" benign action_end
```

Attendere che l'acquisizione e la decodifica offline siano concluse.
Verificare che il workload benigno non abbia alterato le precondizioni;
se serve una ricreazione o un reset, non cancellare volumi indiscriminatamente.
Documentare lo stato e avviare una nuova prova se i container cambiano.

### Terminale A: finestra di riproduzione manuale

```bash
python3 collection/collect.py capture "$CVE" "$RUN_ID" vulnerability --seconds 90 --isolated-lab
```

### Terminale B: marcatori e osservazione

```bash
python3 collection/collect.py mark "$CVE" "$RUN_ID" vulnerability action_start
# Svolgere il test manuale già revisionato e autorizzato nel laboratorio.
python3 collection/collect.py mark "$CVE" "$RUN_ID" vulnerability action_end
```

Non eseguire azioni dopo la chiusura della finestra. I marcatori indicano
i confini dichiarati dall'operatore, non sono l'istante esatto del bug.
Gli health check vengono eseguiti prima della raccolta, non durante.
Il collector osserva tutta la VM, compresi Docker e i comandi operatore.

### Ground truth, chiusura e riepilogo

Aprire `ground_truth.json` nel percorso stampato da init; inserire
expected_effect, observed_effect, verification_method, descrizione del
workload benigno, note sul controllo dello stato, stato della riproduzione.
Copiare evidenze indipendenti in `evidence/` e indicarne i percorsi
relativi, ad esempio `evidence/verification.txt`. Non usare soltanto un
alert Falco come prova dell'effetto. La conferma richiede verifica manuale
e file non vuoti; il software non verifica il significato delle evidenze.

Stati: not_tested / confirmed / not_confirmed / inconclusive.
Non inventare una conferma se il risultato non è chiaro.

```bash
python3 collection/collect.py finish "$CVE" "$RUN_ID"
python3 collection/collect.py verify "$CVE" "$RUN_ID"
python3 collection/collect.py summary
python3 lab/lab.py stop "$CVE"
```

finish archivia il risultato e gli hash. Può finalizzare anche le prove
incomplete per documentarne il fallimento. Dopo finish i dati del run
non vanno modificati; verify confronta i file con gli hash registrati
(integrità accidentale, non firma crittografica). Per ripetere una prova
usare un nuovo init, dopo avere ripristinato e verificato lo stato iniziale.
Il launcher 1.4 non elimina i volumi: start/stop da soli non sono un reset
completo. Le fasi idle, benign, vulnerability sono separate e in ordine.
Non sovrascrivere una fase fallita. Prima di chiudere una prova esaminare
anche i log del collector. Non eseguire più acquisizioni contemporaneamente.

## 3. File del modulo

| File | Responsabilità |
| --- | --- |
| collect.py | CLI check, smoke, init, capture, mark, finish, verify, summary |
| collectors.py | Lettura locale, cattura SCAP, journal, Docker, decodifica offline |
| experiment.py | Correlazione con lab 1.4, finestre, marker, stati, ground truth e qualità |
| storage.py | Percorsi privati, metadati JSON, timeline, hash e indice CSV |
| collection_config.json | Durate, timeout, limiti di spazio, snaplen |
| scenarios.json | Protocollo comune ai 20 casi e tre suggerimenti benigni per il pilota |
| README.md | Installazione, procedura, formati, criteri e limiti |

## 4. Collocazione dei risultati

Stessa base del launcher: `CVE2PATCH_LAB_HOME`, oppure
`~/CVE2Patch-lab`. Solo codice/configurazioni/README sono da versionare in
Git. Non committare né esportare automaticamente tracce, log o evidenze.
La cattura host-wide può contenere nomi, argomenti e porzioni di buffer
sensibili; directory private e dati sintetici sono obbligatori.
Le tracce raw rimangono in VM, salvo esportazione esplicita e sanitizzata.

```text
experiments/
  index.csv                         # summary: una riga per run o CVE non avviata/bloccata
  diagnostics/                      # smoke
  CVE-NNNN-NNNN/
    analysis.md                     # annotazione manuale a livello CVE
    observability.json               # valutazione manuale; specificare supporting_run_ids
    runs/
      <RUN_ID>/
        metadata.json
        lab_run.json
        compose.generated.json
        collection_config.json
        timeline.jsonl
        ground_truth.json
        evidence/
        idle/
          window.json
          events.scap
          events_index.tsv
          events_index.tsv.stderr
          sysdig.stdout.log
          sysdig.stderr.log
          falco.journal.jsonl
          falco.journal.jsonl.stderr
          falco.jsonl
          application/
            <container-id>.log
            <container-id>.log.stderr
          containers_after.json
          phase_result.json
        benign/                       # stessa struttura + actions.jsonl
        vulnerability/                # stessa struttura + actions.jsonl
        quality.json                  # prodotto da finish
```

## 5. Che cosa raccoglie automaticamente

- Traccia binaria SCAP indipendente dalle regole attive. Contiene gli
  eventi supportati dal collector e il contesto disponibile, non tutte
  le syscall o tutti i valori delle strutture kernel.
- Indice TSV senza intestazione: numero evento, timestamp epoch in ns,
  tipo evento, ID container (può mancare o essere abbreviato). La SCAP
  è la fonte originale; l'indice facilita conteggi e correlazioni.
- Journal Falco originale nella finestra temporale UTC. Ogni MESSAGE
  interpretabile come alert JSON viene inoltre esportato in falco.jsonl.
  Il journal conserva anche startup, diagnostica e messaggi in testo.
  Un JSONL vuoto non prova assenza di alert; il journal potrebbe essere
  vuoto perché l'output è instradato altrove. Non vengono modificate le
  impostazioni di Falco per forzare l'output JSON.
- Log Docker di tutti i container inizialmente associati al progetto,
  con timestamp e stdout/stderr separati. Un log vuoto è possibile.
- Identità reali dei container, servizi, immagini, data di avvio e
  restart_count, configurazione Compose e copia dell'ultimo health run
  del launcher; hash del manifest e dei file di configurazione Falco
  locali leggibili, fingerprint del collector e del boot.
- Timeline UTC, marker manuali, durata effettiva, confini delle finestre,
  codici di uscita, dimensioni, conteggi decodificati, primo/ultimo
  timestamp di evento, conteggi per container quando identificabile.
- Esiti di acquisizione e possibili notifiche di drop nel journal. Gli
  errori e i tentativi incompleti non vengono eliminati.

Non raccoglie PCAP, memory dump, credenziali volontariamente, dati
provenienti da host esterni o log applicativi interni non esposti su
stdout/stderr. I log interni pertinenti possono essere aggiunti
manualmente in evidence/, con metodo di acquisizione documentato.

Limiti predefiniti: 60 s per fase, min 15 / max 180 s, 512 MiB per file
SCAP, 64 MiB per file log/indice, almeno 2 GiB di margine disco oltre al
budget stimato. Il limite di dimensione usa prlimit e non ruota/sovrascrive
le catture. Un limite raggiunto è un esito incompleto. La snaplen è 80 byte:
riduce i buffer registrati, non anonimizza i dati. Un file SCAP può
comunque contenere contesto sensibile. I limiti sono personalizzabili
entro vincoli nel JSON; restano immutati per un run.

## 6. Metodologia e interpretazione

- I 20 casi rimangono nel development set esistente, senza sostituzioni.
  I due blocchi configurati (aiohttp, Polkit) sono riportati da summary
  e non vengono avviati o catturati.
- init richiede application_health_ok della versione 1.4, hash del
  profilo/Compose coerenti, corrispondenza delle immagini e servizi attivi.
  Il risultato di salute non dimostra vulnerabilità. La cattura verifica
  identità container, versioni, boot e fingerprint Falco prima di ogni fase.
- Il risultato acquired_pending_review significa che tutte le acquisizioni
  e decodifiche richieste sono terminate e i marker risultano coerenti.
  Non significa completezza scientifica. I drop del collector rimangono
  unknown finché verificati; i log diagnostici vanno esaminati. I contatori
  del journal Falco sono soltanto indicazioni, non misure esaustive.
  Il monitoraggio concorrente può influenzare la prestazione della VM.
- eligible_for_review richiede inoltre annotazioni minime e ground truth
  manuale confermata/non confermata; non è ammissibilità definitiva.
- La configurazione Falco viene fingerprintata a inizio/fine fase; gli
  hash non garantiscono che tutte le regole caricate da path esterni
  siano state censite. Documentare ruleset/caricamenti e metriche in VM.
- I timestamp wall-clock e i timestamp degli eventi possono differire
  per startup, buffering e scheduling. Controllare primo/ultimo evento
  e marker. Le fasi dello stesso run usano gli stessi container; la
  comparabilità dello stato applicativo richiede verifica umana.
- Separare esito della riproduzione, acquisizione, osservabilità e
  detection. Non attribuire un'assenza di segnale a Falco quando la
  riproduzione o la qualità non sono provate.
- Aggiornare manualmente analysis.md e observability.json confrontando
  baseline, evidenze e falco_inventory.json / sensor_selector.csv.
  L'osservabilità non viene classificata dal software. Valori consigliati:
  not_assessed, observable, partially_observable, not_observable,
  inconclusive, con motivazione e riferimenti a run finalizzati.
- Ripetere inizialmente il protocollo su tre casi diversi (Grafana,
  Next.js, Redis) e definire workload, durata e ripetizioni prima della
  raccolta estesa. Non usare il development set come held-out finale.

## Fonti e stato della validazione

Fonti locali: tesi7.txt; CVE2Patch System Phase 1 Study Plan (05/11/2026);
lab 1.4 e development_set.csv (02–03/12/2026).
Documentazione ufficiale consultata il 03/12/2026:
- https://falco.org/docs/concepts/event-sources/
- https://falco.org/docs/concepts/outputs/channels/
- https://falco.org/docs/concepts/event-sources/kernel/dropped-events/
- https://falco.org/blog/falco-0-38-0/
- https://github.com/draios/sysdig/wiki/sysdig-user-guide
- https://github.com/draios/sysdig/wiki/sysdig-quick-reference-guide
- https://github.com/draios/sysdig/blob/dev/CMakeLists.txt
- https://docs.docker.com/reference/cli/docker/container/logs/
- https://www.freedesktop.org/software/systemd/man/latest/journalctl

Cattura e replay SCAP in VM non verificati in questa consegna.
Sono stati controllati sintassi, CLI, e ciclo di vita con dati simulati;
nessun exploit è incluso, eseguito o automatizzato.
