# CVE2Patch — Collection 0.2

Modulo indipendente da `lab/` 1.4 per raccogliere tracce sperimentali, in
fase esplorativa descritta in tesi7. Lo Study Plan del 5 novembre 2026
resta il riferimento per la futura valutazione, che non è inclusa qui.
Automatizza l'acquisizione, **non** la riproduzione delle vulnerabilità,
la verifica dell'effetto o l'interpretazione delle tracce. Non misura
falsi positivi o la qualità complessiva della detection.

## 1. Installazione e requisiti

Estrarre `collection/` accanto a `lab/` nella radice di CVE2Patch.
Non sostituire né modificare i file del laboratorio.
Sostituire tutti i sette file della precedente versione di collection/
insieme. Lo schema 2 crea nuovi run con una sola finestra di osservazione.
I risultati storici non vengono cancellati o convertiti: i run aperti
con lo schema precedente richiedono un nuovo init; i run già chiusi
restano verificabili e presenti nel riepilogo. Eventuali schede CVE già
esistenti non vengono sovrascritte.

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

Ogni run acquisisce una sola finestra di osservazione. Il protocollo
permette sia di studiare i sensori candidati sia di documentare, quando
disponibile, una riproduzione manuale revisionata in laboratorio. Non
esegue PoC, richieste di test o comandi di exploit.

### Terminale A: ambiente e acquisizione

Dalla radice del progetto nella VM:

```bash
sudo -v
CVE=CVE-2021-43798
python3 lab/lab.py status "$CVE"
# Solo se l'ambiente non è già avviato:
python3 lab/lab.py start "$CVE"
python3 collection/collect.py init "$CVE" \
  --initial-state "Descrivere lo stato iniziale effettivamente verificato" \
  --isolated-lab
```

Copiare l'identificativo RUN_ID stampato da init nella variabile RUN_ID.
Usare il valore reale; PATH indica dove verranno salvati i dati.

```bash
RUN_ID='ID_STAMPATO_DA_INIT'
python3 collection/collect.py capture "$CVE" "$RUN_ID" --seconds 60 --isolated-lab
```

Attendere CAPTURE OPEN. L'acquisizione si ferma automaticamente e
conserva tutte le tracce disponibili. Il messaggio indica l'apertura del
file di cattura, non garantisce esattamente tutti i secondi restanti.
Il collector osserva tutta la VM, compresi Docker e i comandi operatore.

### Terminale B: marcatori temporali (se si svolge un'azione manuale)

```bash
CVE=CVE-2021-43798
RUN_ID='ID_STAMPATO_DA_INIT'
python3 collection/collect.py mark "$CVE" "$RUN_ID" action_start
# Svolgere l'osservazione o il test manuale già autorizzato nel laboratorio.
python3 collection/collect.py mark "$CVE" "$RUN_ID" action_end
```

I marcatori sono facoltativi per la sola raccolta; per associare una
riproduzione dichiarata alla traccia occorrono entrambi, in ordine e
all'interno della finestra. Non sono l'istante esatto del bug.
Gli health check precedono l'acquisizione; non eseguirli durante la finestra.

### Compilazione manuale prima della chiusura del run

Aprire ground_truth.json nel percorso stampato da init.

- observation_description: che cosa è stato osservato e in quale contesto.
- state_control_notes: stato iniziale, eventuali cambiamenti e limiti.
- reproduction_status: not_tested / confirmed / not_confirmed / inconclusive.
- expected_effect, observed_effect, verification_method: compilare secondo
  le evidenze reali quando è stata tentata una riproduzione.
- verified_manually ed evidence_files: per confirmed/not_confirmed occorrono
  verifica manuale e file di evidenza indipendenti non vuoti in evidence/,
  con percorsi relativi (es. evidence/verification.txt).

Se non è stato effettuato un test della vulnerabilità, mantenere
reproduction_status = not_tested, verified_manually = false e non inventare
evidenze. L'osservazione dei sensori non dimostra l'effetto della CVE.
Un alert Falco da solo non costituisce ground truth indipendente.

Esempio per una raccolta esclusivamente osservativa (i campi cve_id e
run_id già generati devono restare invariati):

```json
{
  "observation_description": "Descrivere gli eventi realmente osservati.",
  "state_control_notes": "Descrivere lo stato verificato e le eventuali modifiche.",
  "reproduction_status": "not_tested",
  "expected_effect": null,
  "observed_effect": null,
  "verification_method": null,
  "evidence_files": [],
  "verified_manually": false
}
```

Questo è un estratto esplicativo: aggiornare i campi nel JSON già
generato, non sostituire tutto il file.

### Chiusura e riepilogo

Attendere che l'acquisizione e la decodifica offline siano concluse;
esaminare i diagnostici prima di finalizzare.

```bash
python3 collection/collect.py finish "$CVE" "$RUN_ID"
python3 collection/collect.py verify "$CVE" "$RUN_ID"
python3 collection/collect.py summary
python3 lab/lab.py stop "$CVE"
```

finish archivia il risultato e gli hash; consente anche prove incomplete
per documentarne il fallimento. Dopo finish i dati del run non vanno
modificati; verify controlla l'integrità accidentale, non una firma
crittografica. Per nuove ripetizioni usare un nuovo init dopo aver
verificato lo stato iniziale. Il launcher 1.4 non elimina i volumi:
start/stop da soli non costituiscono un reset completo. Non sovrascrivere
una cattura fallita. Non eseguire più acquisizioni contemporaneamente.

### Analisi manuale dei sensori

Aggiornare analysis.md e observability.json a livello CVE dopo aver
esaminato le tracce. Per ciascun punto di osservazione documentare:

1. Meccanismo e comportamento di sistema atteso dalla documentazione.
2. Tipi di evento e campi Falco candidati, con motivazione.
3. Evidenza concretamente presente nella traccia (run, evento, timestamp).
4. Campi effettivamente osservati e relativa fonte.
5. Limiti e incertezze: capacità teorica del sensore, presenza dell'evento
   e detection della vulnerabilità sono risultati distinti.

Confrontare i candidati con falco_inventory.json e sensor_matrix.csv;
registrare eventuali campi non supportati o non osservati. Riportare
supporting_run_ids per rendere l'analisi tracciabile. Senza riproduzione
confermata, lasciare observability_status = not_assessed per la CVE,
anche se alcuni punti di osservazione risultano effettivamente presenti.

## 3. File del modulo

| File | Responsabilità |
| --- | --- |
| collect.py | CLI check, smoke, init, capture, mark, finish, verify, summary |
| collectors.py | Lettura locale, cattura SCAP, journal, Docker, decodifica offline |
| experiment.py | Correlazione con lab 1.4, finestre, marker, stati, ground truth e qualità |
| storage.py | Percorsi privati, metadati JSON, timeline, hash e indice CSV |
| collection_config.json | Durate, timeout, limiti di spazio, snaplen |
| scenarios.json | Protocollo unico di osservazione comune ai 20 casi |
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
        observation/
          window.json
          actions.jsonl             # solo se sono stati registrati marker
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
          capture_result.json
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

Limiti predefiniti: 60 s per acquisizione, min 15 / max 180 s, 512 MiB per file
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
  identità container, versioni, boot e fingerprint Falco prima della cattura.
- Il risultato acquired_pending_review significa che l'acquisizione e
  le decodifiche richieste sono terminate. I marker vengono classificati
  separatamente come valid, not_recorded o invalid.
  Non significa completezza scientifica. I drop del collector rimangono
  unknown finché verificati; i log diagnostici vanno esaminati. I contatori
  del journal Falco sono soltanto indicazioni, non misure esaustive.
  Il monitoraggio concorrente può influenzare la prestazione della VM.
- eligible_for_observation_review richiede una cattura acquisita e le
  due descrizioni manuali observation_description e state_control_notes.
  eligible_for_reproduction_review richiede inoltre marker validi e
  ground truth verificata manualmente (confirmed/not_confirmed). Questi
  indicatori sono requisiti minimi per una revisione, non giudizi scientifici.
- La configurazione Falco viene fingerprintata a inizio/fine cattura; gli
  hash non garantiscono che tutte le regole caricate da path esterni
  siano state censite. Documentare ruleset/caricamenti e metriche in VM.
- I timestamp wall-clock e i timestamp degli eventi possono differire
  per startup, buffering e scheduling. Controllare primo/ultimo evento
  e marker. Eventuali modifiche dello stato dei container sono segnalate;
  richiedono interpretazione umana e possono limitare le conclusioni.
- Separare esito della riproduzione, acquisizione, osservabilità e
  detection. Non attribuire un'assenza di segnale a Falco quando la
  riproduzione o la qualità non sono provate.
- Aggiornare manualmente analysis.md e observability.json utilizzando
  le evidenze e falco_inventory.json / sensor_matrix.csv.
  L'osservabilità della CVE non viene classificata dal software.
  Valori consigliati: not_assessed, observable, partially_observable,
  not_observable, inconclusive. Le conclusioni sulla CVE richiedono
  riproduzione ed evidenze adeguate, con riferimenti a run finalizzati.
- Partire da Grafana, verificare la raccolta e il metodo di annotazione,
  poi estendere alle altre CVE. Non usare il development set come held-out finale.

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
