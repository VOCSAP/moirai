# CLAUDE.md

Ce fichier guide les agents qui travaillent dans ce dépôt.

## Projet

`moira` est un CLI Windows en Rust. Il tient le registre des dossiers que les agents Claude Code créent ou modifient, et n'autorise une suppression récursive (`moira rm`) que sur ces dossiers, tant que le droit est valide (dernier constat + `[rights] duration` de `config.toml`, 24 h par défaut, jamais réglable par l'environnement ; une écriture constatée ne prolonge un droit de `grant` que si `renew_grant = true`). Le plugin Claude Code qui branche ses hooks est le sous-module `plugin/` (VOCSAP/moirai-plug-in) ; `tests/plugin.rs` le garde aligné sur `observe::EVENTS`. Le plan qui fait foi est [`docs/plan.md`](docs/plan.md) ; ses décisions O1 à O14 sont celles de l'opérateur et ne se rouvrent pas sans lui.

État : conception arrêtée, sondes du lot 1 mesurées ([`docs/probes.md`](docs/probes.md)), tranche A livrée (résolveur, registre, corbeille, `rm`, `mktemp`, `grant`, `ls`, `trash ls/restore/adopt`, `purge`, `config check/accept`, `db init`, `clock reset`). Tranches B1, B2 et B3 livrées : `moira hook <événement>` tient les fenêtres Write/Edit/MultiEdit/NotebookEdit dans `windows.db` et, à un Post réussi qui a fermé sa fenêtre, accorde un droit d'origine `hook` et renouvelle (durée configurée, hors droits `grant` par défaut) les droits valides du scope qui couvrent physiquement le fichier, sur le seul changement que le disque montre entre le Pre et le Post (jamais sur la foi du payload, forgeable) ; un droit expiré n'est jamais réactivé (O13). Le hook, `mktemp` et `grant` tiennent un journal des droits dans `moira.db` (par session déclarée, dans la transaction du droit, 30 jours), que la page de configuration montre en lecture seule ([`docs/adr/0001-journal-des-droits.md`](docs/adr/0001-journal-des-droits.md)). Tranche C1a livrée : les mêmes fenêtres, octrois et renouvellements pour Bash et PowerShell, d'après les seuls candidats que la commande nomme (module `candidates`, texte pur), avec un budget de 500 ms par appel ; ni arrière-plan ni timeout n'accordent ni ne renouvellent. Tranche C1b livrée : inventaires à plat (un handle, `FileIdExtdDirectoryInfo`, module `inventory`, table `inventories` de `windows.db`) du dossier de travail et des zones que la commande nomme. Seule la zone d'un `mktemp -d` accorde un droit `hook`, à l'unique dossier neuf qui porte le nom que `mktemp` lui donne, si aucune fenêtre d'une autre session ne chevauche l'appel ; le dossier de travail et les autres zones ne font que renouveler les droits qui les couvrent. Un verbe de déplacement, ou tout ce que le tokenizer ne voit pas (verbe dynamique, `eval`, bloc PowerShell, code en ligne), annule zones et dossier de travail ; mêmes règles de budget et d'échec fermé. Tranche C2 livrée : au Pre d'un appel shell qui annonce un déplacement visible (`mv`, `git mv`, `move`, `ren`, `Move-Item`, `Rename-Item`, `robocopy /MOV`), chaque porteur d'un droit valide (tout scope) sous lequel la destination se trouve, et sous lequel la source n'était pas, reçoit une marque `revoked` écrite avant l'exécution (module `revoke`, identités par handle) ; seul `grant` la lève. Seuls refus du hook, en code 2 : une marque qui ne peut pas s'écrire (registre illisible compris), ou un déplacement dont la destination, ou la source quand la commande en annonce plusieurs, est illisible alors qu'un droit pourrait être touché (§ 7.2 du plan). Un verbe de déplacement dans un texte opaque (`sh -c`, `eval`, bloc PowerShell) est une destination inconnue ; un mot de déplacement du texte brut que rien n'a annoncé en est une aussi (filet) ; les commandes aveugles sans mot de déplacement visible (commande dynamique, script d'interpréteur, commande encodée) restent la limite acceptée. Tranche C3 livrée : au Post d'un appel shell dont le Pre a annoncé un déplacement (verbe visible, mot de déplacement d'un texte opaque ou filet), aucune création n'est accordée, ni de candidat ni de zone (modifications et renouvellements des candidats restent ; un déplacement aveugle suivi d'une création reste la limite du plan § 7.3) ; `cp`, `copy` et `Copy-Item` nomment `dest/<segment de chaque source>`, et `robocopy` et `xcopy` lisent leur destination à plat comme une zone sans générateur, qui ne fait que renouveler. Lot 3a livré : le garde du Pre (module `pre_guard`, avant la révocation) refuse les suppressions récursives, les sous-commandes réservées tapées comme commande et les écritures dans la configuration et la base. Lot 3b (garde de suppression de l'opérateur) et lot d'activation faits hors dépôt : moira est câblé sur le poste de l'opérateur selon [`INSTALL.fr.md`](INSTALL.fr.md). Travail ouvert : cartes du tracker (refus des emplacements en double, page de configuration en anglais, résidus C2/C3).

## Commandes

Le crate principal est à la racine ; le crate des sondes est dans `probes/` et n'a pas de tests. La feature `test-hooks` redirige dossier de données, horloge, racine de corbeille et injection de fautes ; elle n'est jamais activée dans le binaire installé.

```bash
cargo build --release
cargo test
cargo test --features test-hooks
cargo clippy --all-targets -- -D warnings
cargo clippy --all-targets --features test-hooks -- -D warnings
cargo test --release --features test-hooks --test measures -- --ignored   # réécrit docs/measures.md, dure plusieurs minutes
```

Les tests tournent aussi sous une session Claude Code : ils doivent garder `env_clear` et leurs redirections, sinon ils lisent l'environnement de la session (identifiant de session, dossiers de données).

```bash
cargo build --release --manifest-path probes/Cargo.toml
probes/target/release/junction.exe          # remove_dir_all face aux jonctions et liens
probes/target/release/trash_root.exe C D    # corbeille à la racine des volumes cités
```

## Architecture visée

- Un seul binaire one-shot, lancé à chaque appel d'outil : ni démon, ni réseau, à une exception : la page de configuration est le seul port en écoute et le seul processus durable : boucle locale seulement, temporaire, lancée à la demande, jamais consultée par rm, mktemp ni les hooks. Elle lit `moira.db` en lecture seule (dont le journal des droits, `GET /api/journal`) et n'ouvre jamais `windows.db`, sauf pour accepter la configuration (ci-dessous), seul cas où elle l'écrit. Le coût est mesuré dans [`docs/measures.md`](docs/measures.md) et varie avec la charge du poste : à code de `rm` identique, le p95 de `rm` de 10 fichiers est allé de 20 à 143 ms selon les générations, contre une cible de 60 ms. `moira hook` coûte de 11 à 13 ms (p50) par événement sans droit à écrire, le double quand il écrit un droit.
- Rôles : `moira hook <event>` observe (JSON du hook sur stdin) et ne refuse qu'au Pre, avant d'écrire quoi que ce soit (code 2, une ligne sur stderr) : un appel shell qui contient une suppression récursive (G1 : `rm -r`, `rmdir /s`, `Remove-Item -Recurse`, `find -delete`, `robocopy /MIR` ou `/PURGE`, y compris dans un texte opaque ; le message renvoie vers `moira rm`), un mot de commande `moira` suivi d'une sous-commande réservée (G2 : `grant`, `forget`, `hook`, `config accept`, `db init`, `clock reset`, `trash restore`, `trash adopt`), une écriture ou un déplacement dans le dossier de configuration ou de la base (G3, outils d'écriture compris) ; puis un appel shell qui annonce un déplacement (marque de révocation impossible à écrire ou registre illisible, ou destination, ou source d'une commande à plusieurs déplacements, illisible alors qu'un droit pourrait être touché) : tout autre chemin sort en code 0 sans rien écrire sur stdout, sauf `SessionStart` et `SubagentStart`, qui n'observent rien, ne lisent pas le payload, n'ouvrent aucune base et écrivent une ligne JSON `hookSpecificOutput.additionalContext` (la consigne de pointer `TEMP`, `TMP` et `TMPDIR` vers un dossier `moira mktemp` avant une commande dont les processus enfants créent des dossiers temporaires) ; il ouvre `windows.db` ; il lit `moira.db` à chaque Pre qui annonce un déplacement et ne l'écrit que pour des marques de révocation ou après une écriture constatée (dont la migration d'un schéma plus ancien, seule écriture qu'un Post fasse sans octroi ni renouvellement) ; `moira rm` décide et supprime ; `mktemp` crée un dossier déjà enregistré. Autorisés depuis un appel d'outil : `ls`, `trash ls`, `purge`, `config check`, `config ui`, `config ui --stop`, `doctor` (lecture seule, n'écrit jamais), `db migrate` (ne fait que monter le schéma d'une base existante) et `hook` (Claude Code le lance toujours depuis un appel d'outil). Réservés à l'opérateur (code de confirmation saisi sur la console) et refusés depuis un appel d'outil : `grant`, `forget`, `config accept`, `db init`, `clock reset`, `trash restore`, `trash adopt`. `config accept` se fait aussi depuis la page de configuration (`POST /api/accept/start` puis `/api/accept/confirm`) : le code n'est montré que dans une fenêtre Windows séparée du serveur, jamais dans une réponse HTTP, un seul essai par code (120 s), trois échecs au plus (compte écrit dans `moira.db`, remis à zéro par toute acceptation réussie) et 5 s entre deux départs, et la page refuse quand son serveur a été lancé depuis un appel d'outil (règle de `config accept`, évaluée au démarrage du serveur).
- Deux bases SQLite : les fenêtres Pre/Post (`windows.db`, ouverte par `moira hook` seulement) en `synchronous=OFF`, les droits et révocations (`moira.db`) en `NORMAL`.
- Les détails (modes d'emplacement, renouvellement, déplacements, corbeille) sont dans le plan.

## Invariants

- **Contenu de la configuration verrouillé** : `moira config accept` fixe l'identité des emplacements et le contenu effectif (ligne `policy=` du fichier `state`, clé `policy_seen` de la base). Un changement de mode, de `trash`, d'`applies`, des emplacements, de `[default]` ou de `[rights]` est refusé (`MOIRA-E-CONFIG`) jusqu'à acceptation, là où l'est un emplacement retargeté. Un `config.toml` dont aucune copie ne porte la ligne est refusé de même ; seule la table intégrée est enregistrée sans l'opérateur. Reste : supprimer `config.toml`, `state`, `config_seen` et `policy_seen` ramène à la table intégrée (voir « Limites connues » du plan).
- **Échec fermé** : configuration illisible, chemin non résolu, reparse point, droit absent ou expiré, tout doute donne un refus. Jamais de repli sur une comparaison textuelle de chemins.
- **Identité physique** : un chemin se ramène à une forme Windows, puis l'identité vient du handle (numéro de série du volume + FileId). Depuis WSL, l'inode de `/mnt/<lettre>` n'est pas le FileId (mesuré : FileId + 2) ; on traduit le chemin et on résout côté Windows.
- **Jamais de suppression d'une racine de zone, d'un ancêtre d'objet protégé, ni de la racine d'un dépôt principal.**
- Une corbeille indisponible donne un refus, jamais un effacement définitif.

## Tests et commandes destructrices

Une commande destructrice (`rm -rf`, `rmdir /s`, `Remove-Item -Recurse`, `robocopy /MIR`) est une **donnée** de test, jamais une commande exécutée par un script. Une vraie suppression n'a lieu que dans du code Rust testé, sous un dossier temporaire neuf propre au test ; toute cible de lien y pointe à l'intérieur de ce dossier.

## Agent skills
<!-- setup-matt-pocock-skills: 1.3.1 -->

### Issue tracker

Backlog privé de l'opérateur, hors GitHub. See `docs/agents/issue-tracker.md` (local au poste, non versionné).

### Triage labels

Les cinq rôles canoniques, chaque libellé égal à son nom. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context : `GLOSSARY.md` et `docs/adr/` à la racine, créés au besoin. See `docs/agents/domain.md`.

<!-- project-bootstrap:traceability visibility=public -->
## Traçabilité (dépôt public)

Tout ce qui est commité, poussé, commenté ou documenté ici est lisible, indexé
et archivé par des tiers, y compris après suppression.

- **Anonymisation** : aucun nom de personne, pseudo, adresse mail, nom de
  machine, IP ou hôte interne, chemin absolu contenant un nom d'utilisateur, nom
  d'outil ou de service privé, identifiant de mémoire, de carte, de spec ou de
  session. La règle vaut pour le code, les commentaires, les messages de commit,
  les docs, les fixtures et les captures. Exemples génériques à la place :
  `example.com`, `/path/to/project`, `user@example.com`.
- **Messages de commit** : le changement et sa raison, en termes du projet.
  Une issue ou une PR publique de ce dépôt peut être citée ; une session, un
  agent, un outil interne ou un tracker privé, jamais.
- **Identité git** : les commits portent l'adresse noreply de l'hébergeur
  configurée dans le dépôt, jamais une adresse personnelle.
- **Artefacts de développement hors git** : plans, notes de session, specs de
  travail, brouillons, sorties de sous-agents, payloads JSON, journaux, captures,
  `.scratch/`. Les exclure par `.git/info/exclude`, qui reste local, plutôt que
  par `.gitignore`, qui publie la liste de l'outillage. Restent versionnés : le
  code, les tests, la doc utilisateur et les ADR rédigés sans référence interne.
- **Consignes propres au poste** : dans `CLAUDE.local.md`, non versionné. Ce
  fichier-ci est public et suit les règles ci-dessus.
- **Avant chaque push** : relire `git diff --cached` à la recherche de noms,
  chemins et hôtes ; `gitleaks` sur la plage poussée.
<!-- /project-bootstrap:traceability -->
