# moira

Registre des dossiers créés ou modifiés par les agents, et droit de suppression récursive limité à ces dossiers.

## Langage

**Écriture observée** :
Changement que moira a lui-même mesuré sur le disque entre le début et la fin d'un appel d'outil d'écriture d'un agent. Ce qu'un agent déclare avoir écrit n'en est pas une.
_À éviter_ : touché, modifié (« touché » désigne le mode d'emplacement `touched`)

**Candidat** :
Chemin qu'une commande Bash ou PowerShell nomme elle-même, et que moira examine avant et après l'appel. Seul un candidat réellement apparu peut recevoir un droit ; ce que la commande ne nomme pas n'en reçoit que s'il est le seul dossier neuf d'une zone nommée.
_À éviter_ : cible devinée

**Zone nommée** :
Dossier (en général temporaire : `$TEMP`, `/tmp`) que la commande nomme, ou où un générateur comme `mktemp -d` ou un chemin à nom inconnu (`/tmp/$NOM`) fera apparaître un dossier que la commande ne nomme pas. Seule la zone d'un générateur `mktemp -d` accorde un droit, et seulement si un seul dossier neuf, du nom que donne `mktemp`, y est apparu, qu'aucune autre session n'était au travail et que la commande ne contient aucun verbe de déplacement ni passage que le tokenizer ne sait pas lire. Les autres zones nommées renouvellent seulement les droits qui les couvrent, comme le dossier de travail (décision de l'opérateur du 2026-11-03).
_À éviter_ : dossier deviné

**Inventaire plat** :
Lecture, par un seul handle, des enfants directs d'un dossier (identité, attributs, dates, taille, nom), faite avant et après l'appel pour une zone nommée et pour le dossier de travail. Jamais récursive. Celui du dossier de travail ne fait que renouveler des droits existants ; il n'en accorde jamais.
_À éviter_ : scan, parcours

**Déplacement annoncé** :
Déplacement (`mv`, `git mv`, `move`, `ren`, `Move-Item`, `Rename-Item`, `robocopy /MOV`) que le texte d'une commande Bash ou PowerShell montre, avec ses sources et sa destination, lues au Pre. Un mot de déplacement vu dans un texte opaque (`sh -c`, `eval`, bloc PowerShell, document ici donné à un interpréteur), ou dans le texte brut sans que rien l'ait annoncé (filet), est aussi un déplacement annoncé, de destination inconnue. Un déplacement sans aucun mot de déplacement (programme, script, commande dynamique, Explorateur) n'est pas annoncé : c'est la limite acceptée, sans marque ni refus. Une destination que le texte ne permet pas de lire n'est refusée que si un droit valide pourrait être touché. Une commande qui annonce un déplacement n'obtient aucune création (C3).
_À éviter_ : move détecté, déplacement deviné

**Marque** :
Ligne `revoked` de `moira.db` écrite au Pre, par identité et scope, pour chaque dossier porteur d'un droit valide sous lequel un déplacement annoncé fait entrer ce que sa source n'avait pas déjà sous le même porteur. Elle s'ajoute à ce que `rm` et les octrois lisent, elle persiste et seul `grant` la lève. Une marque qui ne peut pas être écrite fait refuser la commande.
_À éviter_ : révocation (la révocation est l'effet, la marque est la ligne), blocage

**Journal des droits** :
Trace, par session déclarée, des droits obtenus ou renouvelés et des écritures observées qui les ont causés. Il renseigne l'opérateur et ne décide d'aucune suppression.
_À éviter_ : historique, log
