# moirai

`moira` est un CLI Windows qui tient le registre de ce que les agents Claude Code créent ou modifient, et qui autorise une suppression récursive seulement sur ces dossiers.

- **Clotho** : les hooks constatent une création ou une modification et ouvrent un droit.
- **Lachésis** : le droit dure 24 h après le dernier constat.
- **Atropos** : `moira rm` supprime, seulement si le droit est valide.

Principes : un binaire one-shot lancé à chaque appel d'outil, sans démon ni réseau ; échec fermé (en cas de doute, `moira rm` refuse) ; l'autorisation repose sur l'identité physique du chemin (volume + index de fichier), pas sur sa forme textuelle.

## Statut

Conception arrêtée. Lot 1 (sondes) mesuré. Prochaine étape : la spec de la tranche A (résolveur, registre, `rm`, `mktemp`, `grant`, `ls`).

## Documents

- [`docs/plan.md`](docs/plan.md) : le plan qui fait foi (décisions de l'opérateur O1 à O13, modèle de droit, observation, `rm`, corbeille, lots).
- [`docs/probes.md`](docs/probes.md) : les mesures du lot 1 (jonctions, corbeille, WSL, payloads des hooks).
- [`probes/`](probes) : le code des sondes.
