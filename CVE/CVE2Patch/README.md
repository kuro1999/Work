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

## Environment Pipeline · Lettura documentale

Da `CVE/CVE2Patch`, come utente Linux ordinario:

```bash
python3 pipeline.py --cve CVE-XXXX-XXXXX
```

La pipeline legge `output/initial_pool.csv` (oppure `--csv /percorso/file.csv`)
e prepara una scheda con sei campi: identificativo, descrizione, CPE applicativi
ridotti a vendor:product, piattaforma, environment_source ed environment_refs.
Non sceglie un prodotto: tutti i candidati distinti vengono mantenuti.
Anche una lista vuota non impedisce la restituzione documentale.
I link sono dati testuali, non vengono aperti.

Una nuova workspace privata in home contiene:

- `CVE/CVE2Patch/environment_input.txt`: scheda JSON.
- `.opencode/agents/environment-designer.md`: definizione dell'agente.
- `CVE/CVE2Patch/environment_pipeline/generated/readback.json`: risposta effettiva di OpenCode.
- `report.json`: esito, percorsi, hash e risposta verificata.

OpenCode viene invocato una volta con un timeout di 180 secondi. Il prompt
si trova in `environment_pipeline/documentary.py`, costante `PROMPT`.
Il terminale mostra il report JSON con i dati restituiti dall'agente.
`matched_input` (exit 0) indica uguaglianza con la scheda, non una verifica
semantica o una prova indipendente della comprensione del modello.
Errori e risposte mancanti o diverse producono exit 1.

I dati possono essere trasmessi al provider del modello. L'accesso documentale
è limitato dalla configurazione OpenCode; non è un sandbox indipendente.
Niente ricerca esterna, scelta di immagini, Compose, Docker, approvazione
o Falco. Le vecchie modalità environment sono state rimosse; lab e dataset
restano invariati.
