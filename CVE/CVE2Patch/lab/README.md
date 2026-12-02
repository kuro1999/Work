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

## 2. Avviare il primo caso

Prima, se Grafana è ancora attivo dal test manuale, fermare soltanto
quell'istanza con il file Compose locale usato in precedenza:

```bash
cd ~/CVE2Patch-lab/vulhub/grafana/CVE-2021-43798
sudo docker compose -f docker-compose.lab.yml down
```

Tornare alla cartella di progetto contenente `lab/`, quindi:

```bash
python3 lab/lab.py list
python3 lab/lab.py start CVE-2021-43798
python3 lab/lab.py status CVE-2021-43798
python3 lab/lab.py stop CVE-2021-43798
python3 lab/lab.py start CVE-2021-43798
python3 lab/lab.py stop CVE-2021-43798
```

Il secondo avvio controlla che l'ambiente sia ricreabile. Il launcher usa
un progetto Compose distinto da quello manuale, non modifica il file Vulhub
originale, pubblica le porte solo su 127.0.0.1, non avvia due progetti
gestiti contemporaneamente e non rimuove volumi con `down -v`.
Non avvia automaticamente configurazioni con accesso all'host, build locali,
risorse esterne o opzioni non coperte dai controlli. Questi casi
richiedono revisione specifica, non una disattivazione dei controlli.

Grafana: health endpoint normale, versione 8.2.6, database ok.
Risultato atteso: `application_health_ok`. Gli altri casi per ora
possono risultare `containers_started_application_check_pending`:
container running/healthy per Compose non equivale a verifica applicativa.
Polkit resta in revisione manuale. Un esito negativo non esclude una CVE.

## 3. Evidenza e struttura

I risultati vengono salvati in
`~/CVE2Patch-lab/managed_results/<CVE-ID>/` (fuori dal repository).

- `compose.generated.json`: configurazione Compose normalizzata e isolata.
- `run.json`: risultato dell'ultimo avvio riuscito a raggiungere la fase
  di registrazione, timestamp UTC, commit, versione del kernel,
  versioni Docker/Compose/Falco, digest disponibili e hash dei file di regole.
  Non è un audit storico; lo status distingue lo stato corrente dei container
  dall'ultimo risultato registrato. Il digest potrebbe non essere disponibile
  per alcune immagini; i tag remoti possono mutare. Registrare e in futuro
  fissare i digest verificati è necessario per una riproducibilità più forte.
- `development_set.csv`: manifest operativo derivato dal development set
  già selezionato. Nessun nuovo ranking. 20 casi: 18 NETWORK, 2 LOCAL.
  I dati originari completi restano nel dataset di selezione.

Per il primo caso la verifica manuale è già riuscita nella VM originale.
Il launcher non è stato ancora provato con Docker nella stessa VM.
Per gli altri casi bisogna validare il Compose e definire un controllo
applicativo pertinente; non si promette avvio automatico per tutti.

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

Consultazione documentazione ufficiale: 2 dicembre 2026.

- Docker Engine Ubuntu: https://docs.docker.com/engine/install/ubuntu/
- Docker Compose config: https://docs.docker.com/reference/cli/docker/compose/config/
- Docker Compose up: https://docs.docker.com/reference/cli/docker/compose/up/
- Falco pacchetti: https://falco.org/docs/setup/packages/
- Vulhub: https://github.com/vulhub/vulhub
- Dati locali: tesi7.txt, development_set.csv, output terminale della VM
  originale (commit, versioni, verifica Grafana).
