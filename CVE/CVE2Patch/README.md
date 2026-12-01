# CVE2Patch — Sensor Selector Falco

Associa una CVE a capacita' di osservazione della sorgente `syscall` di Falco.
Non modifica il dataset in ingresso, non seleziona il corpus, non genera
regole e non esegue PoC. Ogni CVE ricevuta produce una riga.

## Installazione e utilizzo

Copia la cartella `sensor_selector/` nel repository CVE2Patch sostituendo
i moduli esistenti. Rimuovi il vecchio `sensor_selector/tetragon.py`:
non viene piu' importato. I precedenti CSV di dettaglio possono essere
archiviati o rimossi manualmente; non vengono piu' generati ne' cancellati
automaticamente. Il vecchio launcher puo' restare se richiama `cli.main()`.

Dipendenza esterna: PyYAML. Python 3.10+.

```powershell
python -m pip install PyYAML
python -m sensor_selector --input output/initial_pool.csv
```

Per usare solo le cache gia' disponibili:

```powershell
python -m sensor_selector --input output/initial_pool.csv --offline
```

Per aggiungere l'analisi statica dei PoC nei casi in cui non e' stata
formulata una candidatura documentale:

```powershell
python -m sensor_selector --input output/initial_pool.csv --include-poc
```

`--help` mostra le opzioni, comprese `--output`, `--refresh` e
`--poc-api-budget`. Il launcher originale puo' essere usato al posto di
`python -m sensor_selector`, se presente.

## Input e output

Input: CSV gia' preparato a monte, con almeno `cve_id` e `description`.
Quando presenti, le seguenti colonne sono liste JSON:

- `falco_rule_urls` e `falco_rules`: URL dei file YAML e nomi delle
  regole corrispondenti, allineati per posizione;
- `vulhub_paths`: riferimenti ai README da consultare come documenti;
- `poc_urls`: riferimenti ai PoC consultabili con `--include-poc`.

Le colonne facoltative non vengono usate per escludere CVE. Le altre
colonne del dataset sono ignorate. Ordine delle righe conservato.

Unica esportazione: `sensor_matrix.csv` (nella cartella del CSV di input,
salvo `--output`), con nove colonne:

| Colonna | Significato |
|---|---|
| cve_id | Identificatore CVE |
| comportamento | Comportamento dedotto dalle fonti |
| capacita_falco | Famiglie di osservazione candidate |
| eventi_falco | Tipi di evento candidati, non osservati |
| campi_falco | Campi tecnici Falco, dalla regola o come esempi del catalogo |
| fonte | Fonti consultate o usate per motivare la proposta |
| link_fonte | URL corrispondenti, nello stesso ordine |
| stato | Candidato, da verificare o evidenza insufficiente |
| nota | Limiti dell'associazione ed eventuali errori di lettura |

`candidato` indica una proposta documentale, non una conferma di
detection. `da_verificare` indica una proposta debole o parziale (es.
un percorso nel payload, un indizio in un PoC o la sola descrizione NVD).
`evidenza_insufficiente` non equivale a impossibilita' di osservazione.

Eventi, famiglie e campi sono aggregati per CVE: non si assume che ogni
campo sia valorizzato su ogni evento della riga. I riferimenti consentono
di ritornare alla regola o al documento originale per il controllo puntuale.

## Moduli

- `cli.py`: lettura del dataset, download/cache, orchestrazione e unica esportazione.
- `rules.py`: estrazione lessicale di eventi e campi dalle regole Falco identificate
  per nome; espansione limitata a macro e liste locali.
- `vulhub.py`: estrazione documentale di comportamenti espliciti dai README.
- `poc.py`: analisi statica facoltativa dei PoC.
- `falco_capabilities.py`: catalogo iniziale centralizzato delle capacita' Falco.
- `selection.py`: associazione delle evidenze alle capacita', stato e note.
- `presentation.py`: schema e formattazione della matrice finale.
- `cache.py` e `utils.py`: download controllati, cache e utility.

## Limiti e riproducibilita'

L'arsenale e' una classificazione preliminare documentale, non esaustiva.
Le regole sono analizzate lessicalmente: macro esterne, negazioni,
eccezioni e override richiedono revisione. Nessun campo e' garantito per
tutti gli eventi. Le chiamate di sistema disponibili nella documentazione
possono non essere acquisite con la configurazione reale di Falco.
Le evidenze esplicite da catene multi-CVE sono scartate, la CVE resta nel CSV.

Le cache esistenti `sensor_rule_cache/`, `sensor_vulhub_cache/` e
`sensor_poc_cache/` vengono riutilizzate per evitare download inutili.
Conserva uno snapshot delle fonti e, nella fase sperimentale, registra
versione di Falco, driver e configurazione. I branch remoti possono cambiare.

Riferimenti ufficiali consultati il 1 dicembre 2026:

- https://falco.org/docs/reference/rules/supported-events/
- https://falco.org/docs/reference/rules/supported-fields/
- https://falco.org/docs/concepts/event-sources/kernel/tuning/
