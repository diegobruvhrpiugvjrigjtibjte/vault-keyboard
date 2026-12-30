<p align="center"><img src="docs/screens/icon.png" width="96" height="96" alt="Icona di Vault Keyboard"></p>

<h1 align="center">Vault Keyboard</h1>

<p align="center">Una tastiera Android con il lucchetto: cifri e apri messaggi, foto, file e QR code<br>senza uscire dalla chat in cui stai scrivendo.</p>

<p align="center">
  <a href="https://github.com/diegobruvhrpiugvjrigjtibjte/vault-keyboard/releases/download/v1.0.1/VaultKeyboard-1.0.1-Android.apk"><b>Scarica l'APK (1.0.1)</b></a> ·
  <a href="https://vaultsemplice.com/keyboard?lang=it">Sito</a> ·
  <a href="README.md">English</a> ·
  <a href="NOTICE.md">Avvisi</a>
</p>

Vault Keyboard è una tastiera normale per tutte le app, basata su [AnySoftKeyboard](https://github.com/AnySoftKeyboard/AnySoftKeyboard), con dentro la cifratura di [Vault Semplice](https://vaultsemplice.com). Il lucchetto a sinistra dei suggerimenti apre un pannello sopra i tasti. Quello che crea si apre nelle altre app Vault Semplice, e apre quello che creano loro. Non ha account né permesso internet.

<p align="center">
  <img src="docs/screens/it-light-kb.png" width="200" alt="La tastiera in una chat, con il pulsante Apri per il messaggio cifrato appena copiato">
  <img src="docs/screens/it-light-panel.png" width="200" alt="Il pannello Vault sopra i tasti">
  <img src="docs/screens/it-light-text.png" width="200" alt="Cifratura di un messaggio">
  <img src="docs/screens/it-light-open.png" width="200" alt="Un messaggio decifrato con il pulsante per rispondere cifrato">
</p>

## Cosa fa

- **Messaggi cifrati.** Scrivi nel pannello e tocchi *Cifra e invia*: l'app della chat riceve solo il testo cifrato. Per leggerne uno, copialo: il lucchetto diventa *Apri*. *Rispondi cifrato* continua con la stessa password o la stessa persona.
- **Foto.** Cifra un'immagine negli appunti, una della galleria, o scattane una che non passa dalla galleria. Luogo, data e fotocamera vengono tolti dalla foto, a meno che tu non chieda di tenerli.
- **File.** Cifra qualsiasi file fino a 64 MB in un `.vault` e lo mette direttamente nella chat (nelle app che accettano file dalla tastiera), oppure condividilo o salvalo. Apre i `.vault` dagli appunti, dalla memoria o da *Condividi*.
- **Vault QR.** Crea un QR code il cui testo, link o accesso Wi-Fi compare solo con la password. Legge i QR con la fotocamera o da un'immagine; i link si vedono prima di aprirli.
- **Contatti e chiavi.** Salva le persone con una password condivisa o con la loro chiave pubblica post-quantum, crea o importa la tua chiave, confronta a voce i codici di sicurezza.
- **Opzioni.** Tre livelli di forza contro i tentativi, scadenza, numero di aperture, Core Lock con documento di recupero separato.
- **Password.** Un generatore con lunghezza e simboli, direttamente nel campo che stai compilando.
- **Dalle altre app.** Seleziona un testo e scegli *Vault* nel menu, oppure condividi un file con *Vault*.
- **Una tastiera completa.** Suggerimenti, correzione, gesti, riga dei numeri, appunti, backup e tutte le impostazioni di AnySoftKeyboard. Italiano, inglese, spagnolo, francese e tedesco sono già dentro.
- **Le emoji di Android 17** (Unicode 17, Noto 3D), disegnate da un carattere dentro l'app, anche sui telefoni meno recenti. Gli altri vedono le emoji del loro telefono.
- **Chiara, scura, nera o con i tuoi colori.** Pannello in italiano e inglese.

<p align="center">
  <img src="docs/screens/it-dark-kb.png" width="200" alt="Tema scuro">
  <img src="docs/screens/it-dark-panel.png" width="200" alt="Il pannello Vault, scuro">
  <img src="docs/screens/it-dark-qr.png" width="200" alt="Un Vault QR appena creato">
  <img src="docs/screens/it-dark-emoji.png" width="200" alt="La pagina delle emoji">
</p>

## Cifratura

Il codice è quello dell'app Android principale di Vault Semplice, provato sugli stessi file campione delle altre app.

| | |
|---|---|
| Vault e messaggi con password | formato 4: Argon2id 64 MiB con 3, 6 o 10 passaggi, AES-256-GCM, nessun dato leggibile |
| Per la chiave di una persona | ibrido ML-KEM-1024 + X25519, HKDF-SHA-512, AES-256-GCM |
| Core Lock | da 50 a 1000 strati e un documento di recupero protetto dalla sua password |
| QR code | Vault QR (VQR1) |
| Vault vecchi | si aprono ancora i formati 1, 2 e 3, Core Lock 1 e 2 e il vecchio testo cifrato |

Formato dei file: [FORMAT-4.md](https://github.com/diegobruvhrpiugvjrigjtibjte/vault-semplice/blob/main/docs/FORMAT-4.md).

## Privacy

- **Nessun permesso internet**: la tastiera non può mandare da nessuna parte quello che scrivi. Nessun account, nessuna statistica, nessuna segnalazione degli errori.
- Il pannello ha un campo di testo suo: l'app in cui ti trovi riceve solo il risultato cifrato.
- L'ultima password resta in memoria per 10 minuti o finché lo schermo si spegne; puoi disattivarlo. Le password e le chiavi che scegli di ricordare sono cifrate con il Keystore di Android.
- Quello che copi dopo aver decifrato viene tolto dagli appunti dopo un minuto.
- Il pannello non si può fotografare con uno screenshot. I dati della tastiera non finiscono nel backup cloud di Android.
- Permessi: vibrazione; dizionario personale; contatti, solo se attivi i suggerimenti dei nomi.

## Installazione

1. Scarica [VaultKeyboard-1.0.1-Android.apk](https://github.com/diegobruvhrpiugvjrigjtibjte/vault-keyboard/releases/download/v1.0.1/VaultKeyboard-1.0.1-Android.apk) sul telefono e aprilo.
2. Apri Vault Keyboard, tocca *Attivala* e accendila nell'elenco. Android mostra lo stesso avviso per ogni tastiera.
3. Tocca *Sceglila come tastiera*.

Android 10 o successivo. Lo SHA-256 dell'APK è in [SHA256SUMS.txt](https://github.com/diegobruvhrpiugvjrigjtibjte/vault-keyboard/releases/download/v1.0.1/SHA256SUMS.txt). Lo SHA-256 del certificato di firma è
`7f:1c:26:31:db:aa:8f:13:f8:44:f8:62:14:e0:dd:f0:01:1b:46:f0:23:d8:2a:3f:8b:b9:f3:8e:d1:0e:7c:de`.

## Limiti

- **Una password dimenticata o una chiave privata persa non si recuperano.** Salva una copia della chiave.
- Scadenza e numero di aperture sono rispettati dalle app Vault Semplice; non sono una garanzia crittografica contro chi copia il file e cambia l'orologio o il programma.
- Chi riceve deve avere un'app Vault Semplice, il sito o questa tastiera per aprire quello che mandi.
- Alcune app non accettano immagini o file da una tastiera: in quel caso usa *Condividi*. Alcune accorciano i messaggi molto lunghi: manda un file.
- Un'app che ha il permesso di leggere lo schermo (accessibilità) può vedere un messaggio mentre è aperto.
- I file sono elaborati in memoria, fino a 64 MB. Per quelli più grandi usa l'app Vault Semplice.
- La versione 1.0.1 è stata controllata con le prove automatiche; la 1.0.0, con la stessa interfaccia, anche su emulatori Android 10 e Android 17. Nessuna delle due è ancora stata provata su telefoni veri.

## Licenza

Due licenze, spiegate in [NOTICE.md](NOTICE.md):

- tutto quello che viene da AnySoftKeyboard: [Apache License 2.0](LICENSE), Copyright Menny Even-Danan e i collaboratori di AnySoftKeyboard. Loro non fanno né approvano questa versione;
- la parte Vault Semplice (`ime/vault`, `tools-vault`, nome e icona): Copyright 2026 Diego Lacarbonara, codice pubblico con la [PolyForm Noncommercial License 1.0.0](LICENSE-VAULT.md) e [permessi aggiuntivi](PERMISSIONS.md). L'app ufficiale è gratuita per tutti, anche per lavoro. Per mettere questa parte in un prodotto che fa guadagnare serve una [licenza commerciale](COMMERCIAL.md).

Segnalazioni di sicurezza: [SECURITY.md](SECURITY.md).
