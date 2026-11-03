# Mesures de lancement

Produit par `tests/measures.rs` (test ignoré), sur le binaire de release compilé avec `test-hooks`. Chaque ligne donne la médiane (p50) et le 95e centile (p95), en millisecondes, de 20 lancements par `CreateProcess`, sur un volume NTFS local. Les arbres de la suite sont créés avant le lancement mesuré. Le binaire mesuré est celui des tests, compilé avec `test-hooks` : son `startup_check` coûte 6 à 12 ms que le binaire installé ne paie pas. Les lignes `hook` lancent `moira hook <événement>` avec, sur stdin, la charge utile d'un appel `Write` (environ 4 Ko) ; le temps inclut son écriture, et `PostToolUse` ferme la fenêtre qu'un `PreToolUse` non mesuré vient d'ouvrir. La ligne « right granted » mesure un `PostToolUse` qui constate la création d'un dossier et inscrit le droit dans `moira.db` ; la ligne « right renewed » mesure un `PostToolUse` qui constate un nouveau fichier dans un dossier déjà couvert par un droit valide et en prolonge l'échéance dans `moira.db`.

Cible indicative, non vérifiée par le test : `rm` de 10 fichiers en moins de 60 ms (p95) avec la résolution du scope, moins de 25 ms avec la table `sessions`.

**La cible est tenue.** Pour `rm` de 10 fichiers, le p95 mesuré est de 27.1 ms en mode suppression, à côté du parent (p50 24.8 ms), de 27.0 ms en mode corbeille (p50 21.4 ms) et de 25.6 ms en mode suppression vers la corbeille (p50 20.8 ms), sous les 60 ms visés. Le lancement à vide (p95 10.2 ms) et `ls` (p95 15.0 ms) restent sous la cible de 25 ms ; la cible de 25 ms avec la table `sessions` n'est mesurée par aucune ligne. Voir « Limites connues » dans [`plan.md`](plan.md).

| Cas | p50 (ms) | p95 (ms) |
|---|---|---|
| idle launch (`paths`) | 8.8 | 10.2 |
| `ls` | 10.4 | 15.0 |
| `mktemp` | 24.6 | 27.9 |
| `rm`, deletion mode, 10 files, beside the parent | 24.8 | 27.1 |
| `rm`, deletion mode, 1000 files, beside the parent | 102.3 | 115.5 |
| `rm`, deletion mode, 10000 files, beside the parent | 976.7 | 1090.3 |
| `rm`, trash mode, 10 files | 21.4 | 27.0 |
| `rm`, trash mode, 1000 files | 28.6 | 33.8 |
| `rm`, trash mode, 10000 files | 72.6 | 80.1 |
| `rm`, deletion mode, 10 files, into the trash | 20.8 | 25.6 |
| `rm`, deletion mode, 1000 files, into the trash | 93.2 | 131.6 |
| `rm`, deletion mode, 10000 files, into the trash | 731.7 | 1076.2 |
| `purge` of one entry of 1 000 files | 83.8 | 103.9 |
| `hook PreToolUse`, Write payload | 11.4 | 13.3 |
| `hook PostToolUse`, Write payload | 11.4 | 12.4 |
| `hook PostToolUse`, Write that created a folder (right granted) | 22.1 | 23.5 |
| `hook PostToolUse`, Write of a new file in a folder with a valid right (right renewed) | 19.8 | 26.2 |
