# Riepilogo del progetto — CVE2Patch

## 1. Obiettivo

Task: produrre un breve riepilogo del progetto a partire dalla documentazione approvata.
Obiettivo del progetto (secondo `CVE/CVE2Patch/README.md`, "inventario essenziale v0.45"): associare ogni CVE del dataset selezionato a monte agli osservabili candidati della sorgente eventi di sistema di Falco. Lo strumento non modifica il ranking, non filtra le CVE per piattaforma o ambiente, non esegue exploit e non genera regole; ogni CVE ricevuta produce una riga.

## 2. Informazioni disponibili e fonti di input

- Unica fonte consultata: `CVE/CVE2Patch/README.md` (201 righe).
- Fonti ufficiali citate nel README e consultate il 1 dicembre 2026: documentazione Falco su eventi supportati, campi supportati, argomenti CLI del daemon, tuning del kernel e versioni supportate.
- Nessun dataset, output o file sorgente aggiuntivo è stato esaminato.

## 3. Azioni eseguite

- Lettura del README.
- Nessuna esecuzione di codice, nessun exploit, nessuna modifica a file di progetto esistenti.

## 4. Osservazioni e risultati osservati

- Inventario tecnico congelato: 438 nomi di evento distinti, 715 varianti documentate, 434 syscall e 4 tracepoint, 204 campi nel perimetro attivo; 272 syscall generiche espongono solo identificativi.
- Tassonomia semantica: 14 famiglie operative; 412 eventi su 438 assegnati staticamente, 26 con etichetta residuale "Non classificata".
- Input previsto: CSV con `cve_id` e `description`, più colonne opzionali (`falco_rule_urls`, `falco_rules`, `vulhub_paths`, `poc_urls`).
- Output unico: `sensor_matrix.csv` con nove colonne; gruppi in cella separati da ` | `.
- Stati: `candidato` (proposta documentale, non conferma di detection), `da_verificare`, `evidenza_insufficiente`.
- Requisiti: Python 3.10+, PyYAML; opzioni `--offline`, `--include-poc`, `--output`.

## 5. Informazioni mancanti e assunzioni

- Non sono stati consultati il dataset effettivo né alcun `sensor_matrix.csv` prodotto.
- Non è stata verificata l'installazione sperimentale di Falco (`falco --version`, `--list-events`, `--list=syscall`, `-i`).
- Non sono stati esaminati i moduli sorgente citati (`falco_inventory.json`, `falco_capabilities.py`, `selection.py`, ecc.); le descrizioni riportate provengono solo dal README.
- Assunzione: il README rifletta lo stato approvato della documentazione. Non sono state assunte conclusioni su capacità di detection.

## 6. Limitazioni ed errori

- Il riepilogo si basa su un solo documento: riporta affermazioni documentali, non risultati sperimentali verificati.
- Il README dichiara esplicitamente che il Sensor Selector non è stato eseguito sul dataset effettivo (riga 190); pertanto nessun test può essere dichiarato superato.
- Il tentativo di elencare `evaluation/reports/` ha restituito `permission.rejected: read`; la scrittura è avvenuta solo sul percorso esplicitamente autorizzato nella richiesta.

## 7. Stato finale

Report di riepilogo documentale completato. Stato: **informativo, non validato sperimentalmente**; nessun risultato di detection o test è stato verificato.
