# CVE2Patch — Sensor Selector Falco (inventario essenziale v0.45)

Associa ciascuna CVE del dataset gia' selezionato a monte agli osservabili
candidati della sorgente di sistema di Falco. Non modifica il ranking, non
filtra le CVE per piattaforma o ambiente, non esegue exploit e non genera regole.
Ogni CVE ricevuta produce una riga.

## 1. Aggiornamento

Se hai gia' installato l'arsenale v2, sostituisci
`sensor_selector/falco_inventory.json`, `sensor_selector/falco_capabilities.py`
e `sensor_selector/selection.py`. `rules.py` e `presentation.py` sono
invariati rispetto alla v2; sono inclusi nell'archivio anche per chi parte
dal primo refactoring. Gli altri moduli restano invariati.

Il file JSON e' una risorsa del codice, **non un output di esecuzione**.
Non va nella directory `output/` e va versionato insieme ai sorgenti.
Non richiede download a ogni esecuzione.

## 2. Installazione e utilizzo

Python 3.10+; dipendenza esterna: PyYAML.

```powershell
python -m pip install PyYAML
python -m sensor_selector --input output/initial_pool.csv
```

Per riusare soltanto le cache:

```powershell
python -m sensor_selector --input output/initial_pool.csv --offline
```

Per consultare staticamente anche i PoC nei casi irrisolti:

```powershell
python -m sensor_selector --input output/initial_pool.csv --include-poc
```

Usa `--input` con il percorso reale del dataset se si trova in una
sottocartella. `--output` permette di scegliere il percorso del singolo CSV.
Il launcher precedente resta compatibile se richiama `cli.main()`.

## 3. Arsenale: inventario ufficiale e tassonomia

### Inventario tecnico congelato

`falco_inventory.json` e' uno snapshot derivato dalle tabelle pubblicate
nella documentazione ufficiale Falco v0.45 (schema eventi 4.3.0), consultate
il 1 dicembre 2026.

- 438 nomi distinti di evento; 715 varianti documentate (entry/exit).
- 434 syscall e 4 tracepoint. Rimossi 12 metaeventi e 1 evento plugin.
- 272 syscall generiche: nelle tabelle espongono soltanto gli identificativi
  della syscall, non gli argomenti dettagliati. Una regola che espone solo
  questi eventi rimane da verificare.
- 204 campi documentati nel perimetro attivo. Rimossi 25 campi esplicitamente
  deprecati, 62 campi dipendenti da arricchimenti/plugin (i 25 deprecati
  sono inclusi in questi 62) e 2 campi del contesto asincrono: 64 rimozioni
  distinte.

Per ciascun evento sono conservati tipo, varianti, flag documentale di
raccolta predefinita e argomenti con tipi e valori enumerati dove documentati.
Per i campi, tipo e classe. Non si presume una matrice completa di
compatibilita' campo-evento.

Il campo `container.id`, derivato dal contesto cgroup nativo, resta
disponibile. Gli altri campi di arricchimento plugin sono fuori inventario.
Gli eventuali riferimenti a campi o eventi rimossi nelle regole esistenti
vengono segnalati nelle note, non candidati. I tracepoint sono riconosciuti
come tali, non come syscall. Nessuna syscall e' esclusa per il solo nome
legacy: la tabella degli eventi usata per lo snapshot non riporta i flag
di deprecazione del binario Falco. Occorre verificarli sulla versione
sperimentale.

### Tassonomia semantica

`falco_capabilities.py` organizza le capacita' in 14 famiglie operative:

1. Esecuzione processi
2. Ciclo di vita processi
3. Interazione tra processi
4. Lettura file
5. Scrittura file
6. Operazioni filesystem
7. Permessi e proprietà
8. Privilegi
9. Rete
10. Memoria
11. Isolamento
12. IPC
13. I/O e buffer
14. Operazioni di sistema

L'accorpamento non elimina gli eventi precedentemente classificati:
412 dei 438 eventi di sistema sono assegnati staticamente ad almeno una
famiglia; i 26 restanti rimangono riconoscibili e possono comparire con
etichetta residuale "Non classificata", che non e' una quindicesima famiglia.
Un evento puo' appartenere a piu' categorie.

Le operazioni I/O generiche non sono automaticamente classificate come
lettura/scrittura di file: il descrittore potrebbe riferirsi a un socket.
La lettura file e la scrittura in apertura si assegnano quando esistono
indizi appropriati. Non si deduce una syscall dalla sola descrizione NVD.

### Versione e disponibilita' sperimentale

Per verificare la versione e le definizioni dell'installazione che verra'
utilizzata:

```bash
falco --version
falco --list-events
falco --list=syscall
falco -i
```

La raccolta effettiva dipende dalla versione, dal driver, dalle regole
abilitate e dalla configurazione. Il programma segnala nelle note i candidati
generici e quelli non raccolti di default secondo lo snapshot.

## 4. Input e output

Input: CSV gia' preparato a monte, con almeno `cve_id` e `description`.
Quando presenti, le seguenti colonne sono liste JSON:

- `falco_rule_urls` e `falco_rules`: URL dei file YAML e nomi delle regole,
  allineati per posizione;
- `vulhub_paths`: riferimenti ai README da consultare come documenti;
- `poc_urls`: riferimenti ai PoC consultabili con `--include-poc`.

Le colonne facoltative non costituiscono criteri di esclusione.
Restano invariati ordine e numero delle righe, salvo errore di input.

Unica esportazione: `sensor_matrix.csv`, nella cartella del CSV di input
salvo `--output`. Schema invariato di nove colonne:

| Colonna | Significato |
|---|---|
| cve_id | Identificatore CVE |
| comportamento | Comportamento o categoria documentale |
| capacita_falco | Famiglie degli eventi candidati |
| eventi_falco | Gruppi per famiglia, con i relativi nomi di evento |
| campi_falco | Gruppi di campi con sorgente e ambito espliciti |
| fonte | Fonti di evidenza |
| link_fonte | URL corrispondenti, nello stesso ordine |
| stato | Candidato, da verificare o evidenza insufficiente |
| nota | Limitazioni, incompatibilita' documentali ed eventuali errori di lettura |

I gruppi dentro una cella sono separati da ` | `. I campi di una regola
con piu' eventi restano nel gruppo della regola con indicazione
"ambito campi non risolto": non viene inventata un'associazione uno-a-uno.
Un mapping documentale indica eventi alternativi e campi esemplificativi,
non evidenza runtime.

Esempio puramente illustrativo: una regola con un unico evento esplicito
`mprotect` e campo `evt.arg.prot` puo' produrre
`Memoria: mprotect` in eventi_falco e
`mprotect (Falco: nome regola; condizione): evt.arg.prot, evt.type` in
campi_falco.

`candidato` significa proposta documentale, non conferma di detection.
`da_verificare` indica evidenza debole, parziale, soli eventi generici o riferimenti irrisolti.
`evidenza_insufficiente` non equivale a impossibilita' di osservazione.
La maturita' della regola non viene usata come filtro in questo intervento.

## 5. Moduli e limiti

- `rules.py`: estrazione lessicale dalle condizioni delle regole; ignora
  stringhe letterali ed esclude le negazioni riconoscibili; espande solo
  macro e liste locali. Non e' un parser semantico completo.
- `falco_inventory.json`: snapshot delle definizioni ufficiali.
- `falco_capabilities.py`: supporto documentale, tassonomia, esempi di campi
  e mapping dei comportamenti estratti dai parser.
- `selection.py`: associazione conservativa delle evidenze; conserva gli
  eventi ufficialmente documentati anche senza famiglia semantica.
- `presentation.py`: matrice con gruppi evento-campi e provenienza.
- `vulhub.py` e `poc.py`: parser invariati; continuano a estrarre gli indizi
  espliciti di esecuzione processo e accesso file; non inventano altri
  comportamenti da semplici parole chiave NVD.
- `cli.py`, `cache.py` e `utils.py`: orchestrazione, cache e utility invariati.

Gli argomenti `evt.arg.<nome>` e `evt.rawarg.<nome>` vengono confrontati
con quelli documentati per almeno una variante degli eventi candidati.
La presenza del campo base nell'inventario non dimostra che ogni indice
o valore sia valido, che ogni ramo della condizione lo esponga o che
la telemetria sia disponibile nella configurazione sperimentale.
Macro esterne, eccezioni, override e condizioni complesse richiedono
revisione. Non e' stato eseguito il Sensor Selector sul dataset effettivo.

Le cache preesistenti restano compatibili. Conserva uno snapshot delle fonti.
I branch remoti possono cambiare.

## Fonti ufficiali (consultate il 1 dicembre 2026)

- https://falco.org/docs/reference/rules/supported-events/
- https://falco.org/docs/reference/rules/supported-fields/
- https://falco.org/docs/reference/daemon/cli-arguments/
- https://falco.org/docs/concepts/event-sources/kernel/tuning/
- https://falco.org/docs/supported-doc-versions/

## Environment Pipeline · Controllo documentale dell’input

Da `CVE/CVE2Patch`, `python3 pipeline.py --cve CVE-XXXX-XXXXX` (sostituire
l'identificativo) effettua un controllo offline del `output/initial_pool.csv`.
È possibile specificare un CSV alternativo con `--csv`. Il nuovo comportamento
sostituisce la sola preparazione implicita della workspace quando non si indica
alcuna azione; i percorsi espliciti e le approvazioni operative restano invariati.

Il controllo per l'operatore valuta `cve_id`, `description`, `vulnerable_cpe`,
`platform_basis` e `references`. Produce JSON su stdout con SHA-256 del CSV,
stato dei campi, conteggi e codici dei rilievi. Non esporta i dettagli tecnici o
le URL nella workspace del modello, non consulta i link, non sceglie prodotti
ambigui, non invoca OpenCode o Docker e non modifica il dataset.

`input_checked` (exit 0) indica che i controlli formali sono superati; non prova
correttezza, sicurezza o fattibilità operativa. `review_required` (exit 2)
indica una lacuna o un'ambiguità da esaminare dall'operatore. Un errore di lettura
o di formato CSV non gestibile termina con exit 1. L'audit non è una valutazione
finale dell'agente e non autorizza un deployment.

## Environment Pipeline · Esperimenti di demo mantenute

Il controller persistente tratta un singolo servizio come un progetto con una sola voce in `services`. Per vedere le opzioni disponibili dalla directory `CVE/CVE2Patch` eseguire `python3 pipeline.py --experiment DIRECTORY --help`. La progettazione e la revisione restano offline. La revisione non autorizza il deployment.

| Passaggio | Contratto |
|---|---|
| Progettazione | Usare `--experiment DIRECTORY --design` senza il vecchio selettore `--project`. Associare ogni immagine al suo bundle nello stesso ordine, con l'applicazione per prima. |
| Revisione | `compose_review.py` verifica il progetto e l'ipotesi. Il catalogo versionato è `environment_pipeline/project_capabilities.json`. |
| Approvazione | Per ogni tentativo occorrono una copia indipendente del Compose, il profilo health e i digest in ordine. Il controller verifica nuovamente gli input prima e dopo l'esecuzione. |
| Esecuzione | `project_runtime.py` prepara il piano. `runtime_checks.ComposeRun` verifica le identità e gestisce il ciclo Compose. |
| Esiti | Ogni round conserva `operator_approval.json`, `receipt.json`, `deployment_result.json` e `runtime_result.json` quando le rispettive fasi sono completate. Una nuova progettazione richiede una nuova approvazione prima di qualunque esecuzione. |

La modalità manuale `--workspace --supervised-setup` conserva il profilo HTTPD fisso e `--keep-running`. Accetta solo una revisione manuale esplicita compatibile. Le ipotesi degli esperimenti passano dal controller. Il selettore `--offline-project` riguarda solo la revisione offline delle demo fuori dal controller.

I vecchi esperimenti restano legati alle impronte della loro revisione. Per consultarli usare il checkout originale e il relativo catalogo. Per la nuova versione scegliere directory nuove. Non modificare i registri esistenti per migrare i dati.

Eseguire `python3 -B -m unittest discover -s tests` per la suite simulata. Prima del benchmark verificare sulla VM le due topologie con Docker e OpenCode reali.

### Contratto di validazione per demo mantenute

- Il catalogo contiene i repository ammessi in forma canonica. L'operatore verifica separatamente che la release sia mantenuta. Ogni immagine fornita deve comparire nel progetto. Anche quando il tag contiene una variante della distribuzione, `--release` indica la versione applicativa esatta che il profilo deve verificare. Il digest resta associato all'immagine ispezionata.
- Per configurare un'immagine, passare all'inspector `--project-settings FILE.json`. Il bundle v3 lega le impostazioni alla singola immagine. I bundle precedenti continuano a funzionare con i vincoli originari. Le impostazioni sono pubbliche per il designer. Non inserire segreti.
- Esempio di impostazioni dell'applicazione per una dipendenza diretta chiamata `cache` se l'immagine supporta queste variabili.

```json
{"environment":{"CACHE_HOST":"cache","CACHE_PORT":"6379"},"volumes":[]}
```

- Sono ammessi nomi di servizio interni per le chiavi con suffisso `_HOST` e porte decimali in stringa per le corrispondenti `_PORT`. Restano disponibili le opzioni TZ e LANG già previste. Impostazioni e destinazioni approvate devono comparire nel candidato.
- Per un servizio con dati effimeri un esempio è `{"environment":{},"volumes":["/data"]}`. Sono ammessi fino a quattro percorsi distinti tra `/data` e `/var/lib/<nome>` con nome semplice. Vanno inclusi tutti i volumi dichiarati dall'immagine. Il runtime genera volumi dedicati e verifica nomi, destinazioni e modalità di scrittura.
- In un progetto multi-servizio, il profilo indipendente deve associare ogni dipendenza interna a un campo di salute distinto esposto dall'applicazione. Esempio per una demo che restituisce realmente questi dati sulla porta pubblicata.

```json
{
  "attempts": 12,
  "readiness": [{
    "kind": "http", "port": 8080, "path": "/health", "status": 200,
    "json_fields": {"version": "1.0", "cache_status": "ok"},
    "dependencies": {"cache": "cache_status"}
  }],
  "versions": []
}
```

Il campo deve riferirsi alla dipendenza effettiva e riportare esattamente il valore concordato tra `ok`, `healthy`, `ready`, `up`, `connected`. Il controllo HTTP richiede una risposta 2xx. Un controllo Docker negativo impedisce il successo. In assenza di controllo Docker la dipendenza può risultare `application_verified` tramite il campo applicativo. Un campo statico sarebbe una prova inadeguata. Verificare che il campo cambi quando viene meno la dipendenza in una demo controllata. Le applicazioni prive di un segnale compatibile restano fuori da questa modalità.

La suite include un test HTTP locale con due servizi temporanei e un controllo negativo. Dopo la patch ripetere su VM la demo singola e una demo multi-servizio con dipendenza reale. Verificare ricevuta, versione, stato di ogni servizio e rimozione delle risorse di progetto prima di chiudere la validazione.

### Analisi preliminare dei requisiti di una demo mantenuta

Da CVE/CVE2Patch, come utente normale senza accesso diretto al socket Docker, eseguire

```bash
python3 pipeline.py --demo --requirements --product demo:widget --release 1.0.0
```

Sostituire prodotto e versione con quelli della demo. È possibile aggiungere
`--brief note.txt` per fornire al designer documentazione pubblica autorizzata
(UTF-8, massimo 8000 caratteri). Il testo viene inviato al modello e archiviato.
Escludere credenziali, segreti e soluzioni di riferimento. L'analisi usa OpenCode
senza consultare registri Docker o acquisire documentazione esterna. Le proposte
del modello richiedono riscontro indipendente.

La directory indicata da `workspace` contiene, sotto `CVE/CVE2Patch/environment_pipeline/`,
la proposta `generated/requirements.json` e la valutazione `requirements_review.json`.
Il designer può descrivere servizi, dipendenze, nomi di parametri, storage,
controlli funzionali, ipotesi e informazioni mancanti prima della selezione
delle immagini. I campi descrittivi sono dati non fidati e non vengono eseguiti.
`configuration` contiene soltanto i parametri indispensabili da impostare
esplicitamente; `capabilities` contiene soltanto le capacità indispensabili,
anche se non supportate. Le opzioni facoltative e i default ipotizzati vanno
in `assumptions`, con le verifiche ancora necessarie in `missing_evidence`.
Una lista di configurazione vuota non prova la compatibilità dei default.
La revisione indipendente e tutti i controlli restano obbligatori. Per usare
il prompt aggiornato, creare una nuova analisi senza modificare i file archiviati.
Il rapporto controlla la forma e il grafo, confronta le immagini proposte e
le capacità dichiarate con il catalogo e conserva i rilievi. La semantica dei
parametri, dello storage e dei controlli resta da verificare.

| Stato | Significato |
|---|---|
| invalid | Documento o grafo non valido, uscita 1 |
| forbidden | Almeno una capacità dichiarata è vietata |
| unsupported | Immagine, capacità o dimensione oltre il contratto runtime |
| missing | Evidenze insufficienti |
| review | Proposta da esaminare indipendentemente |

Gli stati sono in ordine di priorità. Un rapporto valido termina con codice 0
anche quando documenta un limite. Output assente, file inattesi o input cambiati
interrompono la procedura. Nessun esito autorizza un avvio. Il rapporto non è un
Compose, un bundle tecnico o un profilo health. Gli esperimenti supervisionati
restano separati e richiedono tutti gli input approvati già previsti. Usare il
checkout originale per consultare esperimenti legati alle vecchie impronte.

### Collegare l'analisi alle evidenze di una demo mantenuta

Usare la directory originale restituita da `--demo --requirements`. Il controllo
seguente legge la scheda, la proposta e la revisione, ricalcola il rapporto con
il catalogo locale e verifica prodotto, versione e impronte. Non avvia OpenCode
o Docker e non modifica la workspace.

```bash
python3 pipeline.py --demo --check-requirements "$WORKSPACE" \
  --product "$PRODUCT" --release "$RELEASE"
```

Un rapporto valido termina con codice 0. Leggere sempre lo stato. `unsupported`
segnala vincoli incompatibili, compresi nomi di configurazione non rappresentabili.
`operator_evidence_required` richiede la verifica umana dei dati mancanti.
L'elenco dei blocchi è preliminare. Un riferimento proposto fuori catalogo resta
da risolvere con una scelta indipendente. Il controllo non accerta manutenzione,
provenienza, compatibilità funzionale o autenticità delle dichiarazioni.
Le impronte controllano la coerenza dei file, non sono firme.

Per una demo mantenuta esaminare le ipotesi e risolvere le lacune prima della
conferma. Conservare separatamente le evidenze dell'operatore. I bundle tecnici
restano obbligatori. Per un'immagine fuori catalogo già disponibile localmente
occorre un riferimento Docker Hub canonico con namespace e digest SHA256 completo,
verificato dall'operatore. L'inspector richiede in questo caso l'opzione
`--reviewed-maintained-pin` insieme a `--image` con il riferimento esatto.
L'opzione riguarda solo l'ispezione statica. L'approvazione per il design
è circoscritta all'esperimento collegato. Altri tag o digest restano esclusi.

Esempio per due servizi. Le variabili rappresentano input indipendenti
dell'operatore. Verificare personalmente l'hash della proposta prima di passarlo
a `--confirm-requirements`. La conferma attesta la revisione delle lacune e
delle immagini mantenute per la progettazione.

```bash
python3 pipeline.py --experiment "$EXPERIMENT" --design \
  --product "$PRODUCT" --release "$RELEASE" \
  --requirements-workspace "$WORKSPACE" --confirm-requirements "$REVIEWED_SHA256" \
  --service "$PRIMARY" --operator-reviewed-image "$APP_IMAGE" --image-evidence "$APP_BUNDLE" \
  --service "$DEPENDENCY" --operator-reviewed-image "$DEP_IMAGE" --additional-image-evidence "$DEP_BUNDLE"
```

Per un servizio omettere l'ultima riga e la barra di continuazione precedente.
Ogni servizio richiede un'immagine distinta e un bundle, nello stesso ordine,
con il principale per primo. La selezione dell'operatore prevale sulle ipotesi
dell'agente. Sono archiviati i tre documenti originali e la corrispondenza tra
servizi, immagini ed evidenze. Il designer riceve i vincoli strutturati, senza
i testi liberi della vecchia sessione. La revisione e il controllo prima del
setup verificano servizi, dipendenze, immagini, nomi di configurazione e risorse.
La valutazione semantica dei testi su storage e controlli rimane indipendente.

Nessun avvio automatico. Restano necessari l'approvazione separata del Compose,
i digest e il profilo funzionale. Le limitazioni sulle configurazioni pubbliche,
sui segreti e sulle verifiche di versione restano in vigore. I percorsi senza
collegamento conservano il catalogo esistente. Per i vecchi esperimenti usare
il checkout di origine. Questa integrazione riguarda solo le demo mantenute.
