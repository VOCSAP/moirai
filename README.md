# moirai

`moira` est un CLI Windows qui tient le registre de ce que les agents Claude Code créent ou modifient, et qui autorise une suppression récursive seulement sur ces dossiers.

- **Clotho** : les hooks constatent une création ou une modification et ouvrent un droit.
- **Lachésis** : le droit dure 24 h après le dernier constat.
- **Atropos** : `moira rm` supprime, seulement si le droit est valide.

Principes : un binaire one-shot lancé à chaque appel d'outil, sans démon ni réseau, à une exception : la page de configuration est le seul port en écoute et le seul processus durable : boucle locale seulement, temporaire, lancée à la demande, jamais consultée par rm, mktemp ni les hooks ; échec fermé (en cas de doute, `moira rm` refuse) ; l'autorisation repose sur l'identité physique du chemin (volume + index de fichier), pas sur sa forme textuelle.

## Statut

Tranche A livrée : résolveur et identité physique, registre, configuration, corbeille, `rm`, `mktemp`, `grant`, `ls`. Tranche B3 livrée : `moira hook` tient les fenêtres Pre/Post des outils d'écriture, accorde un droit (origine `hook`) et prolonge de 24 h les droits valides du scope qui couvrent le fichier écrit, sur ce que le disque montre entre le Pre et le Post, jamais sur la foi de l'événement ; un droit expiré n'est jamais réactivé ; les autres droits naissent de `mktemp` ou de `grant`. Prochaines étapes (voir le plan, § Lots) : tranche C (observation Bash/PowerShell), puis adaptation du garde de suppression et lot d'activation.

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

`moira hook` est lancé par les hooks de Claude Code, avec le JSON de l'événement sur stdin ; il sort toujours en code 0.

`grant`, `config accept`, `db init`, `clock reset`, `trash restore` et `trash adopt` sont réservés à l'opérateur : ils demandent la saisie d'un code affiché sur la console et sont refusés depuis un appel d'outil.

## Documents

- [`docs/plan.md`](docs/plan.md) : le plan qui fait foi (décisions de l'opérateur O1 à O13, modèle de droit, observation, `rm`, corbeille, lots).
- [`docs/probes.md`](docs/probes.md) : les mesures du lot 1 (jonctions, corbeille, WSL, payloads des hooks).
- [`probes/`](probes) : le code des sondes.
