# Model Router v0.1

Modulo trasversale di raccomandazione deterministica per documentazione, trattamento di testo non sensibile e revisione progettuale innocua. Non invoca modelli, non modifica OpenCode, non esegue strumenti e non gestisce la riproduzione di vulnerabilità. La selezione e ogni escalation sono manuali.

## Livelli

- free: DeepSeek V4.1 Flash 1214 Free (candidato da verificare).
- light: GPT-6 Luna.
- standard: GPT-6.2 Sol.
- advanced: GPT-6.3 Astra.

I nomi sono quelli mostrati nell'interfaccia del progetto; gli ID provider/model sono volutamente null fino alla verifica. I livelli sono ipotesi operative, non risultati di benchmark. Nessuna garanzia di gratuità futura o risparmio di quota.

## Uso dalla radice Work

```powershell
python model_routing/router.py --task format --data public
python model_routing/router.py --task architecture --data synthetic
python model_routing/router.py --task format --data public --outcome quality_failed --current free --escalations 0
python -m unittest discover -s model_routing/tests -v
```

`--no-free` esclude il livello gratuito. `project_approved` indica che l'intero contesto è stato approvato per il provider GPT selezionato; `restricted` interrompe il routing. I task gratuiti devono avere un contesto interamente pubblico o sintetico, inclusi istruzioni, cronologia e file eventualmente iniettati. Usare un workspace/sessione separati per non esporre materiale di tesi riservato. Non immettere segreti, ground truth o held-out data.

Gli esiti `quality_failed` e `passed` sono dichiarazioni dell'operatore a seguito di una verifica indipendente. Non usare l'autovalutazione del modello come unica prova. Il limite di due escalation per task richiede che l'operatore mantenga il contatore `--escalations` aggiornato; non è un limite applicato a OpenCode. Registrare task, modello effettivo, esito, motivazione, escalation e consumo se disponibile, senza contenuti riservati. Permessi negati, restrizioni di sicurezza, quota esaurita o informazioni mancanti richiedono stop.

Per versionare con la allowlist Git esistente aggiungere soltanto `!/model_routing/README.md` e `!/model_routing/routing_policy.json` a `.gitignore`. I file Python sono già ammessi.

Riferimenti consultati il 16 dicembre 2026: https://opencode.ai/docs/models/ e https://opencode.ai/docs/console/models/ .
