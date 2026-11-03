# Mesures de lancement

Produit par `tests/measures.rs` (test ignoré), sur le binaire de release compilé avec `test-hooks`. Chaque ligne donne la médiane (p50) et le 95e centile (p95), en millisecondes, de 20 lancements par `CreateProcess`, sur un volume NTFS local. Les arbres de la suite sont créés avant le lancement mesuré. Le binaire mesuré est celui des tests, compilé avec `test-hooks` : son `startup_check` coûte 6 à 12 ms que le binaire installé ne paie pas. Les lignes `hook` lancent `moira hook <événement>` avec, sur stdin, la charge utile d'un appel `Write` (environ 4 Ko) ; le temps inclut son écriture, et `PostToolUse` ferme la fenêtre qu'un `PreToolUse` non mesuré vient d'ouvrir. La ligne « right granted » mesure un `PostToolUse` qui constate la création d'un dossier et inscrit le droit dans `moira.db` ; la ligne « right renewed » mesure un `PostToolUse` qui constate un nouveau fichier dans un dossier déjà couvert par un droit valide et en prolonge l'échéance dans `moira.db`. Les lignes « Pre + Post » additionnent deux lancements : un `Write` dont rien ne change, puis un appel `Bash` (charge utile de moins de 1 Ko, `cwd` dans une zone en mode `created`) qui ne nomme aucun candidat (`ls`), en nomme un (`mkdir out`) ou dix, sans que le harnais crée quoi que ce soit entre le Pre et le Post, et un `mkdir` dont le dossier est créé entre les deux, ce qui inscrit un droit.

Cible indicative, non vérifiée par le test : `rm` de 10 fichiers en moins de 60 ms (p95) avec la résolution du scope, moins de 25 ms avec la table `sessions`.

**La cible est tenue.** Pour `rm` de 10 fichiers, le p95 mesuré est de 30.0 ms en mode suppression, à côté du parent (p50 27.7 ms), de 28.1 ms en mode corbeille (p50 22.1 ms) et de 25.3 ms en mode suppression vers la corbeille (p50 23.7 ms), sous les 60 ms visés. Le lancement à vide (p95 9.0 ms) et `ls` (p95 11.0 ms) restent sous la cible de 25 ms ; la cible de 25 ms avec la table `sessions` n'est mesurée par aucune ligne. Voir « Limites connues » dans [`plan.md`](plan.md).

**La cible est tenue.** Pour un appel Bash qui ne nomme aucun candidat, le Pre et le Post réunis coûtent 20.3 ms (p50) et 22.9 ms (p95), contre 40 ms visés au p50 ; un Write dont rien ne change coûte 20.7 ms (p50) et 29.6 ms (p95) dans la même génération de mesures.

| Cas | p50 (ms) | p95 (ms) |
|---|---|---|
| idle launch (`paths`) | 8.4 | 9.0 |
| `ls` | 9.8 | 11.0 |
| `mktemp` | 23.8 | 26.0 |
| `rm`, deletion mode, 10 files, beside the parent | 27.7 | 30.0 |
| `rm`, deletion mode, 1000 files, beside the parent | 117.2 | 135.3 |
| `rm`, deletion mode, 10000 files, beside the parent | 820.9 | 956.2 |
| `rm`, trash mode, 10 files | 22.1 | 28.1 |
| `rm`, trash mode, 1000 files | 29.7 | 35.3 |
| `rm`, trash mode, 10000 files | 77.3 | 82.7 |
| `rm`, deletion mode, 10 files, into the trash | 23.7 | 25.3 |
| `rm`, deletion mode, 1000 files, into the trash | 102.6 | 109.7 |
| `rm`, deletion mode, 10000 files, into the trash | 817.8 | 864.8 |
| `purge` of one entry of 1 000 files | 94.2 | 100.7 |
| `hook PreToolUse`, Write payload | 10.6 | 13.3 |
| `hook PostToolUse`, Write payload | 10.0 | 10.7 |
| `hook PostToolUse`, Write that created a folder (right granted) | 26.7 | 29.5 |
| `hook PostToolUse`, Write of a new file in a folder with a valid right (right renewed) | 18.7 | 22.8 |
| `hook` Pre + Post, Write payload, nothing changed | 20.7 | 29.6 |
| `hook` Pre + Post, Bash payload naming no candidate (`ls`) | 20.3 | 22.9 |
| `hook` Pre + Post, Bash payload naming 1 candidate, not created | 20.8 | 24.3 |
| `hook` Pre + Post, Bash payload naming 10 candidates, none created | 27.0 | 29.0 |
| `hook` Pre + Post, Bash `mkdir` that created a folder (right granted) | 38.4 | 40.8 |
