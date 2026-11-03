# moira

Registre des dossiers créés ou modifiés par les agents, et droit de suppression récursive limité à ces dossiers.

## Langage

**Écriture observée** :
Changement que moira a lui-même mesuré sur le disque entre le début et la fin d'un appel d'outil d'écriture d'un agent. Ce qu'un agent déclare avoir écrit n'en est pas une.
_À éviter_ : touché, modifié (« touché » désigne le mode d'emplacement `touched`)

**Candidat** :
Chemin qu'une commande Bash ou PowerShell nomme elle-même, et que moira examine avant et après l'appel. Seul un candidat réellement apparu peut recevoir un droit ; ce que la commande ne nomme pas n'en reçoit jamais.
_À éviter_ : cible devinée

**Journal des droits** :
Trace, par session déclarée, des droits obtenus ou renouvelés et des écritures observées qui les ont causés. Il renseigne l'opérateur et ne décide d'aucune suppression.
_À éviter_ : historique, log
