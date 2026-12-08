# moirai

[![CI](https://github.com/VOCSAP/moirai/actions/workflows/ci.yml/badge.svg)](https://github.com/VOCSAP/moirai/actions/workflows/ci.yml)

English version: [README.md](README.md)

`moira` est un CLI Windows qui tient le registre des dossiers que les agents Claude Code créent ou modifient, et qui n'autorise une suppression récursive (`moira rm`) que sur ces dossiers.

Plateforme : Windows seulement (x64 et ARM64). Depuis WSL, utiliser l'exécutable Windows.

Le binaire et le plugin moira vont ensemble : le plugin ([VOCSAP/moirai-plug-in](https://github.com/VOCSAP/moirai-plug-in), le sous-module `plugin/`) branche les hooks dans Claude Code, le binaire fait le travail.

- **Clotho** : les hooks constatent une création ou une modification et ouvrent un droit.
- **Lachésis** : le droit dure 24 h (réglable, `[rights]`) après le dernier constat.
- **Atropos** : `moira rm` supprime, seulement si le droit est valide.

Principes :

- Un binaire one-shot, lancé à chaque appel d'outil. Ni démon ni réseau, à une exception : la page de configuration (voir plus bas).
- Échec fermé : configuration illisible, chemin non résolu, reparse point sur le chemin ou reparse point de l'arborescence qui n'est pas un lien, droit absent ou expiré, tout cela donne un refus.
- L'autorisation repose sur l'identité physique du chemin (numéro de série du volume + index de fichier, lus depuis un handle), jamais sur son texte.

## Comment cela marche pour un agent

1. **Constater.** Le plugin moira fait lancer à Claude Code `moira hook <événement>` avant et après chaque appel Write, Edit, MultiEdit, NotebookEdit, Bash et PowerShell. Le hook compare ce que le disque montre entre les deux. Un dossier créé ou modifié sous un emplacement qui le permet reçoit un droit, valide `[rights] duration` après le dernier constat. Chaque écriture ultérieure sous ce dossier renouvelle le droit. Le hook ne se fie jamais au seul payload : il s'appuie sur le changement qu'il a mesuré.
2. **Dossier de travail.** `moira mktemp` crée un dossier déjà enregistré. Sous Bash : `TMP=$(moira mktemp --format posix)`.
3. **Supprimer.** `moira rm <dossier>` ne supprime un dossier que si un droit valide du scope de l'appelant le couvre. Selon l'emplacement, le dossier va à la corbeille (conservé un temps réglé, `moira trash ls`, puis purgé) ou est supprimé directement. Si la corbeille est indisponible, `rm` refuse ; il ne bascule jamais vers un effacement définitif. Les liens symboliques et jonctions de dossier de l'arborescence sont retirés en premier, quelle que soit leur cible, sans jamais être suivis ; tout autre reparse point refuse l'appel. Il ne supprime jamais une racine d'emplacement, un ancêtre d'objet protégé ni la racine d'un dépôt principal.
4. **Les suppressions classiques sont refusées.** Le hook refuse au Pre (code 2, une ligne sur stderr) une suppression récursive tapée dans un appel shell : `rm -r`, `rmdir /s`, `Remove-Item -Recurse`, `find -delete`, `robocopy /MIR` ou `/PURGE`. Le message renvoie vers `moira rm`. Il refuse aussi les sous-commandes réservées à l'opérateur tapées comme commande, et les écritures dans les dossiers de configuration et de base de moira.
5. **Un déplacement bloque un droit.** Quand une commande annonce un déplacement (`mv`, `git mv`, `move`, `ren`, `Move-Item`, `Rename-Item`, `robocopy /MOV`) qui amène un dossier sous un droit valide, le hook marque ce droit comme révoqué avant l'exécution. `moira rm` le refuse alors (`MOIRA-E-REVOKED`) jusqu'à ce que l'opérateur lance `moira grant`.
6. **Indice de début de session.** À `SessionStart` et `SubagentStart`, le hook n'observe rien et écrit une ligne JSON (`hookSpecificOutput.additionalContext`) qui demande à l'agent de pointer `TEMP`, `TMP` et `TMPDIR` vers un dossier `moira mktemp` avant une commande dont les processus enfants créent des dossiers temporaires.

Ce que moira ne voit pas :

- Les créations indirectes faites par des builds, des gestionnaires de paquets ou l'extraction d'archives, sauf si le texte de la commande nomme la cible.
- Les déplacements que le texte de la commande n'annonce pas (mot de commande dynamique, script d'interpréteur, commande encodée). Un tel dossier peut se retrouver sous un droit sans marque.
- Une suppression récursive construite à l'exécution (`rm $FLAGS x`, `shutil.rmtree`).

Ces limites et les autres sont listées dans [`docs/plan.md`](docs/plan.md), section « Limites connues ». La détection de la console de l'opérateur est un garde-fou contre l'erreur, pas une frontière de sécurité contre un agent qui tourne sous le même compte.

## Statut

Ce qui marche : résolution par identité physique, registre, corbeille, `rm`, `mktemp`, `grant`, `forget`, `ls`, `purge`, le hook pour les outils d'écriture et pour Bash et PowerShell (droits, renouvellements, révocation avant un déplacement, copies), le garde du Pre, le verrou de la configuration et la page de configuration. Version 1.0.0, utilisée en production par son auteur. Installation : [INSTALL.fr.md](INSTALL.fr.md).

Limites connues :

- L'observation repose sur ce que le texte de la commande nomme et sur ce que le disque montre autour de l'appel ; voir « Ce que moira ne voit pas ».
- La cible de latence de `rm` (60 ms pour 10 fichiers) est tenue par certaines générations de mesures et dépassée par d'autres, selon la charge du poste : voir [`docs/measures.md`](docs/measures.md).
- Un payload de hook peut être forgé depuis un appel d'outil, donc moira ne s'y fie jamais seul.
- Un droit expiré n'est jamais réactivé par une écriture ultérieure.

## Commandes

```text
moira mktemp [--in <dir>] [--format win|posix|wsl]
moira rm [--] <path>...
moira trash ls [--all] [--json]
moira trash restore <id>
moira trash adopt <letter>:
moira purge
moira grant <dir> [--repo <path> | --session <uuid>]
moira forget <scope>
moira ls [--all] [--json] [--size]
moira config check | config accept | config ui [--stop]
moira db init | db migrate | clock reset
moira hook <event>
moira doctor [--json]
moira paths
moira version | moira --version
```

`moira grant` donne le dossier au scope du dépôt du dossier de travail ; `--repo <path>` désigne ce dépôt à la place (celui qui contient `<path>`, un worktree donnant le même scope), de sorte que l'opérateur peut accorder depuis n'importe quel dossier, et `--session <uuid>` désigne le scope d'une session.

`moira db migrate` met à niveau une base laissée à un schéma plus ancien par un binaire plus récent ; elle ne fait rien sur une base à jour, refuse une base plus récente et est autorisée depuis un appel d'outil. Sans elle, le hook migre la base au premier Post qui constate une écriture ; le Pre d'un appel qui annonce un déplacement est refusé d'ici là.

`moira doctor` vérifie le câblage de ce poste et affiche une ligne par contrôle, `ok`, `warn` ou `fail` : le binaire (une compilation `test-hooks` est un échec), le premier `moira.exe` du `PATH`, les dossiers de données et les bases (ouvertes en lecture seule), la configuration, les hooks de Claude Code (plugin ou `settings.json`, jamais les deux), les règles de refus facultatives et le serveur de la page de configuration. Il n'écrit rien, est autorisé depuis un appel d'outil et sort en code 1 quand un contrôle échoue.

`moira hook` est lancé par les hooks de Claude Code, avec le JSON de l'événement sur stdin. Il sort en code 0 sans rien écrire sur stdout, sauf à `SessionStart` et `SubagentStart` (la ligne JSON décrite plus haut) et au Pre où il peut refuser en code 2 (cas ci-dessus, plus un déplacement dont la marque de révocation ne peut pas s'écrire).

`moira ls --size` ajoute, pour chaque dossier qui porte un droit, la taille totale de son contenu (`B`, `KiB`, `MiB`, `GiB`, une décimale), avant le chemin, et une ligne `total` quand il y a plusieurs dossiers (un dossier situé dans un autre, ou listé deux fois, compte une fois). Le parcours est borné : 2 s par dossier, 10 s au total et 500 000 entrées par dossier. Un point d'analyse (jonction, lien symbolique, point de montage) n'est jamais traversé et compte pour zéro, et le dossier est marqué `links`. Quand un budget (`budget`), le plafond d'entrées (`cap`) ou un sous-dossier illisible (`unreadable`) arrête le décompte, la taille est un minorant affiché `>= N` ; un dossier disparu, remplacé par un autre, ou non atteint dans les 10 s s'affiche `?`. Avec `--json`, chaque droit reçoit `size_bytes` (un nombre ou `null`), `size_complete` et `size_flags`. Sans `--size`, la sortie et le coût sont inchangés.

Réservés à l'opérateur : `grant`, `forget`, `config accept`, `db init`, `clock reset`, `trash restore`, `trash adopt`. Ils demandent la saisie d'un code affiché sur la console, puis une vérification Windows Hello (PIN ou biométrie), et sont refusés depuis un appel d'outil. Un PIN Windows Hello doit être configuré pour le compte. L'acceptation de la configuration depuis la page procède de même : la fenêtre du code, puis le code retapé dans la page, puis une vérification Windows Hello affichée au-dessus de cette fenêtre ; un refus Windows Hello n'enregistre rien, dépense le code et ne compte pas comme un code faux. `forget <scope>` retire un scope, nommé comme `moira ls --all` le montre (`repo:<identité>` ou `session:<uuid>`, en entier), avec ses sessions, ses droits et ses marques de révocation, en une transaction ; sa racine de dépôt principal et son dossier git commun cessent d'être protégés, et la prochaine observation dans ce dépôt enregistre de nouveau le scope. `forget` ne touche jamais au système de fichiers.

## Configuration

`config.toml` liste des emplacements, dans l'ordre, et une règle par défaut. Chaque emplacement a un `mode` :

- `protected` : aucun droit n'est jamais accordé, jamais supprimé. `applies = "self"` ou `"tree"` dit s'il couvre le dossier seul ou son sous-arbre.
- `touched` : un droit est accordé sur une création ou une modification constatée.
- `created` : un droit est accordé sur une création constatée seulement.

`trash` vaut `none` (suppression directe) ou une durée de conservation (`72h`, `3d`, 365 jours au plus). Un chemin sous aucun emplacement suit `[default]`. La table intégrée protège le profil utilisateur, `~/.claude` et `%TEMP%/claude`, et traite `%TEMP%` en `touched`. Le détail est dans [INSTALL.fr.md](INSTALL.fr.md), section 3.

```toml
schema = 1

[[location]]
path = "%TEMP%"
mode = "touched"
trash = "none"

[default]
mode = "created"
trash = "72h"

[rights]
duration = "24h"      # durée de chaque droit et de chaque renouvellement, de 1h à 30d
renew_grant = false   # true : une écriture constatée prolonge aussi les droits donnés par `grant`
```

`[rights]` est optionnelle ; sans elle, ces deux valeurs s'appliquent. Elles ne se règlent que dans ce fichier (ou par `moira config ui`), jamais par une variable d'environnement. Une clé inconnue ou une valeur invalide rend la configuration invalide. Deux emplacements sur un même dossier physique sont refusés.

Le contenu de `config.toml` est verrouillé : un changement de mode, de `trash`, d'`applies`, des emplacements, de `[default]` ou de `[rights]` est refusé (`MOIRA-E-CONFIG`) jusqu'à ce que l'opérateur lance `moira config accept`. `moira config check` rapporte l'état.

## Page de configuration

`moira config ui` lance une page locale ; `moira config ui --stop` l'arrête. C'est le seul port en écoute de moira et le seul processus durable : boucle locale seulement (`127.0.0.1`), lancée à la demande, arrêtée après 30 minutes d'inactivité, jamais consultée par `rm`, `mktemp` ni les hooks. L'adresse porte un jeton.

- On y modifie et on y enregistre `config.toml`. L'enregistrement écrit le fichier ; il ne vaut qu'une fois accepté.
- Deux emplacements sur un même dossier physique ouvrent le fichier modifiable, avec un bandeau d'incohérence et les deux lignes marquées ; l'enregistrement reste désactivé tant que ce n'est pas corrigé.
- L'acceptation peut se faire depuis la page : le code s'affiche dans une fenêtre moira séparée sur le bureau, jamais dans le navigateur, et se retape dans la page sous 120 secondes. Après un enregistrement, la page ouvre l'acceptation. Elle la refuse quand son serveur a été lancé depuis un appel d'outil.
- Deux panneaux : Configuration, et un Journal en lecture seule à deux sous-onglets : les droits (`mktemp`, `grant`, hook) et les refus de suppression de `moira rm` (une ligne par cible refusée, avec son code et une raison en langage clair). Les deux sont conservés 30 jours.
- La page suit la langue du navigateur, français ou anglais.

## Documents

- [`INSTALL.fr.md`](INSTALL.fr.md) : installation (binaire précompilé ou compilation), câblage des hooks, configuration, commandes d'opérateur.
- [`docs/plan.md`](docs/plan.md) : le plan qui fait foi (décisions de l'opérateur O1 à O14, modèle de droit, observation, `rm`, corbeille, limites connues).
- [`docs/measures.md`](docs/measures.md) : les mesures de lancement.
- [`docs/probes.md`](docs/probes.md) : les mesures qui ont précédé la conception (jonctions, corbeille, WSL, payloads des hooks).
- [`probes/`](probes) : le code des sondes.

## Licence

Au choix, sous licence [Apache 2.0](LICENSE-APACHE) ou [MIT](LICENSE-MIT).

Sauf mention contraire de votre part, toute contribution que vous proposez d'inclure dans ce projet, au sens de la licence Apache 2.0, est placée sous la même double licence, sans condition supplémentaire.
