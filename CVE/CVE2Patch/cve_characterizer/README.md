# CVE2Patch — CVE Characterizer

Strumento di caratterizzazione **documentale**, non di selezione dei sensori.
Produce una riga per ogni CVE dell'input. Non esegue exploit, non riproduce
ambienti, non applica filtri kernel/Vulhub e non genera regole di detection.

## Installazione

Copia la cartella `cve_characterizer/` accanto a `output/` nella cartella
interna del progetto (la stessa che contiene `initial_pool.csv` sotto output).
Il pacchetto contiene tutte le sue risorse, compreso `falco_inventory.json`.
Mantieni il vecchio Sensor Selector separatamente se vuoi conservare lo storico.

Richiede Python 3.10+ e la dipendenza PyYAML, gia' utilizzata dal vecchio modulo:

```bash
python -m pip install PyYAML
```

## Esecuzione

Dalla cartella interna CVE2Patch:

```bash
python -m cve_characterizer --input "output/v5.0/initial_pool.csv" --output "output/v5.0/cve_characterization.csv" --include-poc
```

Solo cache, senza rete:

```bash
python -m cve_characterizer --input "output/v5.0/initial_pool.csv" --output "output/v5.0/cve_characterization.csv" --offline --include-poc
```

Se non si desidera consultare i PoC, omettere `--include-poc`.
Il CSV di default si chiama `cve_characterization.csv` e viene scritto nella
cartella dell'input. Se l'input contiene 90 CVE, l'output ne contiene 90;
fornire il pool gia' ridotto a 20 per caratterizzare solo il development set.

### Cache

Le cartelle `sensor_rule_cache`, `sensor_vulhub_cache` e `sensor_poc_cache`
mantengono volutamente i nomi e i formati del Sensor Selector: i download
precedenti rimangono riutilizzabili. La modalita' normale usa i file gia'
in cache e acquisisce solo quelli mancanti. `--refresh` forza un aggiornamento
(deliberatamente incompatibile con `--offline`).
`--poc-api-budget` limita le richieste API GitHub; `GITHUB_TOKEN` e' facoltativo
e non viene scritto nei risultati. Le fonti esterne sono limitate ai riferimenti
gia' indicizzati nel pool; non si esegue codice scaricato.

## Input e output

Colonne necessarie: `cve_id`, `description`, `cwe` (lista JSON).
Riferimenti opzionali del notebook: `falco_rules`, `environment_refs`,
`poc_urls`, `msf_modules`, `edb_ids`. Le liste JSON devono essere valide.
La caratterizzazione non usa i punteggi, i ranking, la presenza di Vulhub
o il vettore kernel/non-kernel come criteri di inclusione.

L'unico CSV contiene:

| Colonna | Significato |
|---|---|
| cve_id | Identificativo univoco. |
| tipo_vulnerabilita | CWE del dataset con etichette locali e meccanismi espliciti del testo. Nessun nuovo codice CWE inventato. |
| tipologia_attacco | Effetti/azioni descritti, distinti dai meccanismi e dalle famiglie Falco. |
| macrofamiglia_falco | Famiglie della tassonomia a 14 categorie, applicate alle associazioni. |
| syscall_falco | Syscall documentate associate, senza duplicati. |
| tracepoint_falco | Soli tracepoint documentati; disgiunti dalle syscall. |
| campi_falco | Campi documentati; se vi sono gruppi distinti, mantiene l'ambito evento/gruppo. |
| indicatore_atteso | Ipotesi documentali e riferimenti da regole, con tipo di provenienza; non un risultato sperimentale. |

Le syscall/campi derivano da due vie: riferimenti lessicali positivi in
regole Falco gia' associate alla CVE, oppure mappature teoriche di operazioni
concrete (esecuzione di processi, lettura e scrittura file). Le descrizioni
vengono analizzate sempre, anche in presenza di regole.
Un generico RCE, una debolezza CWE, una richiesta lato attaccante o un
indizio ambiguo non sono sufficienti per attribuire una syscall al bersaglio.
I campi non sono garantiti disponibili per ogni evento, configurazione
o ramo della condizione; non associare automaticamente tutti i campi a tutte
le syscall. Le celle vuote indicano che l'associazione non e' stata determinata,
non che la CVE e' impossibile da osservare. Gli avvisi sulle fonti mancanti
sono emessi nel terminale, non in un nuovo CSV.

## Struttura

- `taxonomy.py`: classificazione lessicale di CWE, meccanismi e attacchi.
- `characterization.py`: aggregazione documentale, nessuna candidatura o ranking.
- `falco_capabilities.py`, `falco_inventory.json`: inventario e tassonomia Falco.
- `rules.py`, `vulhub.py`, `poc.py`, `evidence.py`: estrazione statica delle fonti.
- `cache.py`, `utils.py`, `cli.py`, `presentation.py`: accesso alle fonti,
  validazione input, orchestrazione e scrittura dell'unico CSV.

## Limiti metodologici

Inventario congelato: documentazione Falco 0.45, schema eventi 4.3.0
(acquisizione dichiarata 1 dicembre 2026). Sono esclusi metaeventi,
plugin e campi esplicitamente deprecati, secondo il perimetro di ricerca.
La tassonomia e le etichette CWE sono locali, non un catalogo universale.
Il parser lessicale non comprende integralmente il codice, le condizioni
Falco o tutte le descrizioni CVE. Regole disabilitate e riferimenti
parziali sono segnalati come tali. Nessuna riga certifica la detection o
la riproduzione di una vulnerabilita'. La validazione empirica e la scelta
delle primitive da utilizzare competono alla fase sperimentale/agentica.
