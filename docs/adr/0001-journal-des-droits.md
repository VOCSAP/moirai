# Le journal des droits vit dans moira.db, pas dans windows.db

La page de configuration montre, par scope puis par session déclarée, les dossiers qui portent un droit et les écritures observées qui les ont causés. Un droit est rattaché à un scope, pas à une session : la page a donc besoin d'une trace propre aux sessions. Cette trace est un journal tenu dans `moira.db`. Le hook, `mktemp` et `grant` y écrivent dans la transaction qui accorde ou renouvelle le droit. La page ne lit jamais `windows.db`.

## Options écartées

- **Lire `windows.db` depuis la page.** Cette base garde chaque appel d'outil avec sa session, sans coût d'écriture supplémentaire. Elle est écartée pour trois raisons : elle n'est ouverte que par `moira hook`, sa rétention de 24 h est plus courte qu'un droit (jusqu'à 30 jours), et elle tourne en `synchronous=OFF` parce que la perdre ne coûte rien. Une vue qui en dépendrait changerait ce dernier point.
- **Journaliser chaque écriture dans `moira.db`.** Toutes les écritures seraient couvertes, mais le hook écrirait dans la base à chaque Post et non plus seulement quand il accorde ou renouvelle un droit. Cela double son coût médian par événement.

## Conséquences

- Une écriture qui n'accorde ni ne renouvelle aucun droit ne laisse aucune trace. C'est le cas d'une écriture dans un dossier `grant` quand `renew_grant = false`. La page le signale.
- Le journal renseigne l'opérateur et ne décide de rien : `moira rm` ne le consulte pas.
- Les identifiants de session viennent de l'appelant. La page les masque comme `moira ls` et les présente comme déclarés.
