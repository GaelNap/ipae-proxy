# ipae_terminal_proxy

> **nginx deployment (no modem).** The eUICC in a PC/SC reader, driven by the
> MS4G mobile simulator, can talk to the local eIM through **nginx** terminating
> TLS with the lab leaf instead of the Python modem + proxy bench below: see
> [`nginx/README.md`](nginx/README.md) (recipes, loopback test, troubleshooting),
> [`docs/NGINX_SETUP.md`](docs/NGINX_SETUP.md) (decisions, runbook, the setup that
> worked) and [`docs/NGINX_PROXY_PLAN.md`](docs/NGINX_PROXY_PLAN.md) (the plan).
> The Python bench stays the alternative when a PC-side terminal is wanted.

Banc de test / proxy pour eSIM IoT (IPAe). Deux processus cooperent :

- **modem** : simule un terminal (ME) face a une eUICC branchee sur un lecteur
  PC/SC. Implemente la boucle proactive CAT/USAT, BIP (canaux TCP vers le proxy
  local), la gestion des timers et le declenchement TAC (`GetEIMPackage`).
- **proxy** : ecoute sur `127.0.0.1:8443`, repond aux requetes DNS de maniere
  synthetique et achemine le TLS vers les serveurs eIM, directement ou via un
  proxy d'entreprise (HTTP CONNECT). Deux modes : **double terminaison TLS**
  (defaut, journalise le clair) ou **relais brut** (TLS bout-en-bout).

La carte croit dialoguer avec un vrai mobile connecte au reseau ; en realite le
PC joue le terminal et route le trafic vers le cloud eIM, en journalisant tout.

## Installation

```
pip install -e .
# ou, sans installation :
pip install -r requirements.txt
```

Dependance : `pyscard`. Python >= 3.11 (utilise `tomllib`).

## Lancement

Superviseur (proxy + modem, surveilles et redemarres) :

```
ipae-terminal-proxy run --config config.toml
# equivalent sans installation :
python -m ipae_terminal_proxy.cli run --config config.toml
```

Un seul processus a la fois :

```
ipae-terminal-proxy proxy --config config.toml
ipae-terminal-proxy modem --config config.toml
```

## Configuration

Priorite : **CLI > variables d'env `IPAE_*` > `config.toml` > defauts**.

- Fichier : `--config config.toml` (defaut : `$IPAE_CONFIG` ou `./config.toml`).
- Env : `IPAE_<SECTION>_<CHAMP>`, ex. `IPAE_PCSC_READER_INDEX=1`,
  `IPAE_LOGGING_LEVEL=DEBUG`, `IPAE_TAC_INTERVAL_SECONDS=60`.
- CLI : raccourcis (`--reader-index`, `--local-port`, `--corporate-proxy`,
  `--log-level`, `--tac-interval`, `--no-tac`) ou override generique
  `--set section.champ=valeur` (repetable).

Voir `config.toml` pour l'ensemble des parametres commentes.

## Inspection du trafic chiffre (double terminaison TLS)

Par defaut (`proxy.tls_mode = "mitm"`) le proxy termine le TLS des deux cotes :

```
IPAe  <== TLS #1 ==>  proxy  <== TLS #2 ==>  eIM
                        |
                  clair journalise (HTTP ESipa / ES9+)
```

Les echanges apparaissent alors en clair dans les logs, composant `HTTP` :

```
HTTP  event=request  direction=IPAe_TO_EIM method=POST path=/gsma/rsp2/esipa/... content_length=412
HTTP  event=response direction=EIM_TO_IPAe status=200 content_type=application/json
HTTP  event=body     direction=EIM_TO_IPAe length=1858        # corps en DEBUG
```

### Certificats du banc

Deux confiances a etablir, dans les deux sens :

| Sens | Qui doit faire confiance | Comment |
|---|---|---|
| IPAe -> proxy | la **carte** doit accepter le certificat du proxy | installer `certs tls/certs/lab-root-ca.der` dans son magasin de confiance |
| proxy -> eIM | le **proxy** doit accepter le certificat de l'eIM | `mitm_upstream_ca_file` |

Montage en place (voir `config.toml`) :

- `mitm_cert_mode = "static"` avec une **PKI de lab a trois niveaux** calquee sur
  la PKI officielle, generee par `certs tls/make-lab-pki.sh` :

  ```
  lab root CA  (lab-root-ca.crt)   <- SEULE a installer dans l'IPAe
    `- lab issuing CA              <- jointe par le proxy dans la chaine
         `- <hote>.crt             <- une feuille par hote
  ```

  Le marqueur `{sni}` dans `mitm_cert_file` est remplace par le nom d'hote
  demande, ce qui donne **une feuille par hote** comme l'officiel (qui n'emet
  jamais de certificat multi-SAN) sans dupliquer la configuration.

  Deux montages coexistent sur disque, on bascule en changeant les deux lignes
  `mitm_cert_file` / `mitm_key_file` de `config.toml` :

  | Montage | Fichiers | Certificats presentes | Emetteur de la feuille |
  |---|---|---|---|
  | 3 niveaux | `{sni}-chain.crt` / `{sni}.key` | feuille + CA intermediaire (1483 o, 3 records) | `Lab MCS TAC ECDSA CA` |
  | **profondeur 1** (courant) | `{sni}-direct.crt` / `{sni}-direct.key` | feuille seule (726 o, 2 records) | `Lab MCS ECDSA CA` = l'ancre de la carte |

  Le montage a 3 niveaux calque l'officiel, mais la carte l'a refuse par
  `bad_certificate(42)` alors que le profil de la feuille etait conforme. Le
  montage profondeur 1 teste l'hypothese que la pile TLS de l'eUICC n'accepte
  que son **ancre comme emetteur direct** -- courant en embarque, et compatible
  avec ce qu'on observe de l'officiel si la carte est ancree sur l'intermediaire
  `Thales DIS MCS TAC ECDSA CA` et non sur la racine. Il a l'avantage de ne rien
  exiger de la carte : l'ancre chargee est inchangee.

  Genere par `LEAF_ISSUER=root bash "certs tls/make-lab-pki.sh"`.
- `mitm_upstream_ca_file = ".../Thales-DIS-MCS-TAC-ECDSA-CA.pem"` : la CA privee
  Thales qui emet les certificats eIM -- la meme que l'IPAe utilise pour faire
  confiance a l'eIM. Elle est absente des magasins systeme et les feuilles eIM
  n'ont pas d'AIA. C'est une CA **intermediaire** (sa racine `Thales DIS MCS
  ECDSA CA` n'est pas fournie) : elle sert d'ancre grace a
  `VERIFY_X509_PARTIAL_CHAIN`, active automatiquement des qu'un fichier est
  fourni. Valide jusqu'en 2033.

Repli disponible : `eim-upstream.pem` epingle directement les trois feuilles
serveur (expirent en 2027). Pour le regenerer, un `openssl s_client` par hote.
Le mode `ca` (`pip install cryptography` puis `ipae-terminal-proxy gen-ca`) reste
utilisable si vous preferez une CA locale generee par SNI cote IPAe ; ses
feuilles suivent le meme profil officiel.

### Profil reproduit

Releve sur le certificat officiel `eim-demo.eu.tac.thalescloud.io` et reproduit
a l'identique par `make-lab-pki.sh` (et par le mode `ca`) :

| Element | Valeur |
|---|---|
| Cle / signature | ECDSA P-256, `ecdsa-with-SHA256` |
| Subject | `L=FR, C=FR, O=…, OU=…, CN=<hote>` (cet ordre d'attributs) |
| Issuer | `emailAddress=…, C=FR, L=Tours, O=…, CN=… TAC ECDSA CA` |
| `keyUsage` | **critical**, `digitalSignature` seul |
| `extendedKeyUsage` | **critical**, `clientAuth` puis `serverAuth` |
| `basicConstraints` | **absent** de la feuille |
| `subjectAltName` | un seul `DNS:` |
| Serial | 12 octets |
| Validite feuille | 2 ans (`mitm_leaf_validity_days`) |
| `notBefore` | antidate de `mitm_leaf_backdate_days` (400 j) |
| Ordre des extensions | SKI, AKI, **EKU, KU**, SAN, CRLDP |

Deux details qui ne sont pas cosmetiques face a une pile embarquee :

- **l'ordre** de la sequence d'extensions et des attributs du DN. Un parseur
  minimal peut les parcourir sequentiellement sans les indexer ; l'officiel
  place EKU avant KU, on fait pareil.
- **l'antidatage**. Une eUICC n'a pas d'horloge : elle se fie a une heure
  memorisee, potentiellement tres en retard. Un certificat emis du jour peut
  donc lui paraitre encore a venir. Les feuilles eIM officielles sont emises
  plus d'un an avant leur usage, et la CA officielle date de 2023 : les CA de
  lab sont donc antidatees **plus** que les feuilles (`CA_BACKDATE_DAYS` >
  `LEAF_BACKDATE_DAYS`), sinon une feuille commencerait avant son emetteur.

  Attention : les CA deja generees ne sont pas reprises par le script (il est
  idempotent). Les CA actuelles sont datees du jour de leur creation ; les
  reantidater implique de regenerer la racine, donc de **recharger la carte**.

La negociation est en outre figee sur ce que l'eIM officiel utilise reellement
(observe en mode `relay`) : `mitm_max_tls_version = "TLSv1_2"` et
`mitm_ciphers = "ECDHE-ECDSA-AES128-GCM-SHA256"` (**C02B**). Verifie dans les
deux sens : la carte et les trois eIM negocient bien TLS 1.2 / C02B.

Ce qui reste impossible a reproduire sans la cle privee Thales : la signature
par la PKI Thales elle-meme. Si l'applet IPAe epingle la CA ou le certificat
Thales, aucun profil de lab ne passera -- seul `--tls-mode relay` fonctionnera.

```
ipae-terminal-proxy proxy --log-level DEBUG    # tls_mode = mitm par defaut
```

Verifiez l'evenement `TLS event=mitm_client_handshake` :

- `result=success` -> le clair est journalise, rien d'autre a faire ;
- `result=failure` -> la carte a refuse notre certificat. Trois options :
  installer la CA (`gen-ca`) dans son magasin de confiance ; utiliser
  `proxy.mitm_cert_mode = "static"` avec un certificat qu'elle accepte
  (`mitm_cert_file` / `mitm_key_file`) ; ou revenir au relais brut
  fonctionnel avec `--tls-mode relay`.

Si l'eIM exige un certificat client (mTLS), seul le mode `relay` peut
fonctionner : la cle privee est dans la carte et le proxy ne peut pas la
presenter (voir `mitm_client_cert_file` pour la branche amont uniquement).

## Journalisation

Un dossier par execution sous `logs/`, contenant les deux sorties :

```
logs/
  modem_20260723_100535_32088/
    modem.log      # lisible (format cle=valeur)
    modem.jsonl    # une ligne JSON par evenement (filtrage, stats, visualisation)
  proxy_20260723_100516_18044/
    proxy.log
    proxy.jsonl
```

Le nom de dossier est `<processus>_<date>_<heure>_<pid>` (`modem`, `proxy` ou
`supervisor`). Composants : `PCSC, APDU, CAT, BIP, TAC, DNS, TLS, HTTP, PROXY`
(+ `SUP` pour le superviseur). Les payloads hexadecimaux complets ne sont emis
qu'en `DEBUG` ; en `INFO` on garde longueur + protocole + hash.

Filtrage PowerShell (recursif sur les dossiers de session) :

```powershell
Get-ChildItem logs -Recurse -Filter modem*.jsonl |
  Get-Content |
  ForEach-Object { $_ | ConvertFrom-Json } |
  Where-Object { $_.component -eq "APDU" -and $_.sw -ne "9000" }
```

## Tests

```
pytest
```

Les tests couvrent TLV, CAT, timers, configuration, journalisation, DNS, relais
TLS, certificats et traces HTTP du mode mitm, le double handshake TLS de bout en
bout (sans carte, en loopback) et le dispatch des commandes proactives (via un
faux transport PC/SC).

## Banc virtuel dans le navigateur (sans carte, sans Python, sans build)

`ipae-xplorer/bolt/` est un module annexe de l'application web : le proxy et
le modem portes en TypeScript sur un reseau en memoire, une carte scriptee, un
eIM factice et un TLS virtuel, qui tournent **dans la page** de l'application
(ou derriere la meme API que le bridge local, servie par le serveur de
developpement). Trois facons de s'en servir :

- bolt.new / StackBlitz : la racine du depot est un projet Vite
  (`package.json`, `vite.config.ts`) qui sert `ipae-xplorer/` ; importer le
  depot (`https://bolt.new/~/github.com/GaelNap/ipae-proxy`, bolt part
  toujours de `main`), puis `npm install && npm run dev` a la racine. Les
  fichiers binaires (PDF, images) font echouer l'import de bolt : les guides
  PDF et les captures d'ecran sont generes localement et ignores par git ;
- un site statique : `cd ipae-xplorer && npx vite build --mode sim` produit
  un dossier `dist/` autonome, publie sur GitHub Pages par
  `.github/workflows/pages.yml` (Settings → Pages → Source : GitHub Actions) ;
- en local avec Node seulement : `cd ipae-xplorer && npm install && npm run dev:sim`.

On visualise alors une execution simulee dans tous les onglets et on la
pilote depuis la page (declenchement TAC, trajet avec ou sans SNI, retrait de
la carte, eIM hors service, bascule mitm / relay...). Voir
`ipae-xplorer/bolt/README.md`.

## Arret propre

`Ctrl+C` ou `SIGTERM`/`CTRL_BREAK` : les canaux BIP sont fermes, la connexion
PC/SC est liberee, les logs sont vides. Le superviseur propage l'arret aux deux
sous-processus (delai de grace configurable) puis force au besoin.

## Note de migration

Ce paquet coexiste avec les anciens scripts (`main.py`, `local_tcp_server.py`,
`bip_manager.py`), laisses intacts comme reference. `main.py` reste la reference
de comportement ; toute la logique protocolaire a ete portee sans changement.
