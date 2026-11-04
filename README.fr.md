# moirai

English version: [README.md](README.md)

`moira` est un CLI Windows qui tient le registre de ce que les agents Claude Code créent ou modifient, et qui autorise une suppression récursive seulement sur ces dossiers.

- **Clotho** : les hooks constatent une création ou une modification et ouvrent un droit.
- **Lachésis** : le droit dure 24 h (réglable, `[rights]`) après le dernier constat.
- **Atropos** : `moira rm` supprime, seulement si le droit est valide.

Principes : un binaire one-shot lancé à chaque appel d'outil, sans démon ni réseau, à une exception : la page de configuration est le seul port en écoute et le seul processus durable : boucle locale seulement, temporaire, lancée à la demande, jamais consultée par rm, mktemp ni les hooks ; échec fermé (en cas de doute, `moira rm` refuse) ; l'autorisation repose sur l'identité physique du chemin (volume + index de fichier), pas sur sa forme textuelle.

## Statut

Livrés : tranche A (résolveur et identité physique, registre, configuration, corbeille, `rm`, `mktemp`, `grant`, `ls`), tranches B1 à B3 (`moira hook` pour les outils d'écriture : droits d'origine `hook` et renouvellement, d'après ce que le disque montre entre le Pre et le Post), tranches C1a, C1b, C2 et C3 (observation de Bash et PowerShell, révocation avant un déplacement, copies) et lot 3a (garde de suppression au Pre du hook). Un droit expiré n'est jamais réactivé. Le lot d'activation est fait sur le poste de l'auteur, selon [INSTALL.fr.md](INSTALL.fr.md). Détail par tranche : `CLAUDE.md`.

Mesures de lancement : [`docs/measures.md`](docs/measures.md). Elles varient avec la charge du poste : selon les générations, la cible de latence de `rm` sur 10 fichiers est tenue ou dépassée.

## Commandes

```text
moira mktemp [--in <dir>] [--format win|posix|wsl]
moira rm [--] <path>...
moira trash ls [--all] [--json]
moira trash restore <id>
moira trash adopt <letter>:
moira purge
moira grant <dir> [--session <uuid>]
moira ls [--all] [--json]
moira config check | config accept | config ui [--stop]
moira db init | clock reset
moira paths
moira hook <event>
```

`moira hook` est lancé par les hooks de Claude Code, avec le JSON de l'événement sur stdin ; il sort en code 0, sauf au Pre où il refuse en code 2 (une ligne sur stderr, rien d'écrit) : une suppression récursive (`rm -r`, `rmdir /s`, `Remove-Item -Recurse`, `find -delete`, `robocopy /MIR` ou `/PURGE` ; la raison renvoie vers `moira rm`), une sous-commande réservée à l'opérateur tapée comme commande, une écriture dans le dossier de configuration ou de la base, puis un déplacement dont la révocation des droits ne peut pas s'écrire.

`grant`, `config accept`, `db init`, `clock reset`, `trash restore` et `trash adopt` sont réservés à l'opérateur : ils demandent la saisie d'un code affiché sur la console et sont refusés depuis un appel d'outil. `config accept` peut aussi se faire depuis la page de configuration : le code s'affiche alors dans une fenêtre séparée sur le bureau, jamais dans le navigateur, et la page est refusée quand elle a été lancée depuis un appel d'outil. La page de configuration suit la langue du navigateur (français ou anglais, anglais dans les autres cas), avec un sélecteur de langue en haut de la page.

## Configuration

`config.toml` liste les emplacements et la règle par défaut ; la table `[rights]` est optionnelle :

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

Sans `[rights]`, ces deux valeurs s'appliquent. Elles ne se règlent que dans ce fichier (ou par `moira config ui`), jamais par une variable d'environnement ; une valeur invalide rend la configuration invalide. Le contenu de ce fichier n'est pas verrouillé par `moira config accept` : voir « Limites connues » dans le plan.

## Documents

- [`docs/plan.md`](docs/plan.md) : le plan qui fait foi (décisions de l'opérateur O1 à O13, modèle de droit, observation, `rm`, corbeille, lots).
- [`docs/probes.md`](docs/probes.md) : les mesures du lot 1 (jonctions, corbeille, WSL, payloads des hooks).
- [`probes/`](probes) : le code des sondes.
