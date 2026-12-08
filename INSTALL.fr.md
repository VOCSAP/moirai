# Installer moira

English version: [INSTALL.md](INSTALL.md)

Public visé : l'opérateur d'un poste Windows qui veut brancher `moira` sur Claude Code. Le modèle de droit et les décisions sont dans [`docs/plan.md`](docs/plan.md) ; ce document ne les répète pas.

Ce guide décrit le câblage tel que le code l'accepte aujourd'hui. Relire le plan avant d'activer sur un poste de travail réel.

## 1. Installer

Plateforme : Windows seulement, x64 et ARM64. Depuis WSL, utiliser l'exécutable Windows.

### Binaire précompilé

Chaque Release GitHub porte deux archives, `moira-<version>-x86_64-pc-windows-msvc.zip` (x64) et `moira-<version>-aarch64-pc-windows-msvc.zip` (ARM64), chacune avec un fichier `.sha256`. Télécharger celle de votre machine et son `.sha256`, vérifier l'empreinte, décompresser et placer `moira.exe` dans un dossier du `PATH` :

```powershell
Get-FileHash .\moira-<version>-x86_64-pc-windows-msvc.zip -Algorithm SHA256
```

L'empreinte doit correspondre au contenu du fichier `.sha256`.

### Compiler depuis les sources

Prérequis : Rust 1.89 ou plus récent (cargo) sous Windows.

```bash
cargo build --release          # produit target/release/moira.exe
cargo install --path .         # copie moira.exe dans ~/.cargo/bin
```

Vérifier que le binaire est sur le `PATH` et affiche sa version (`moira --version` ou `moira version`) :

```bash
moira --version
moira paths
```

La commande affiche `build=`, `hooks=`, `config=` et `db=`. Un binaire installé doit afficher `build=default` et `hooks=none`. N'installez jamais un binaire compilé avec la feature `test-hooks` : elle redirige dossier de données, horloge et corbeille, et sert aux tests seulement ([`CLAUDE.md`](CLAUDE.md)).

### Dossiers de données

| Dossier | Contenu |
|---|---|
| `%APPDATA%\moira` | `config.toml` (votre configuration), `state` (fichier d'état, dont la ligne `policy=` de la configuration acceptée) |
| `%LOCALAPPDATA%\moira` | `moira.db` (droits, révocations, journal des droits, journal des refus de `moira rm`), `windows.db` (fenêtres Pre/Post, ouverte par `moira hook` seulement) |

`moira paths` donne les chemins réels de `config.toml` et de `moira.db`. `windows.db` est dans le même dossier que `moira.db` (déduit de `src/paths.rs` et `src/windows.rs`). Le rôle de `state` est décrit dans le plan § 5.1.

## 2. Premier démarrage et commandes réservées

Sur un poste neuf, `moira config check` répond `MOIRA-E-DB: no moira database yet` : lancez `moira db init` une fois, depuis une console d'opérateur. Plus tard, `moira db init` recrée une base disparue et perd les droits, scopes et révocations qu'elle contenait.

Après l'installation d'un binaire dont le schéma de base est plus récent, la base reste au schéma précédent tant que rien n'y écrit. Le hook la migre au premier Post qui constate une écriture ; d'ici là, le Pre d'un appel qui annonce un déplacement est refusé et le message nomme le remède. `moira db migrate` la met à niveau tout de suite, ne fait rien sur une base à jour, refuse une base plus récente et est autorisée depuis un appel d'outil.

Commandes réservées à l'opérateur : `grant`, `forget`, `config accept`, `db init`, `clock reset`, `trash restore`, `trash adopt`. Elles affichent un code aléatoire sur la console. Elles n'agissent que si vous le retapez, puis si vous passez une vérification Windows Hello (PIN ou biométrie, affichée par Windows lui-même). Un code faux est refusé avant toute demande Windows Hello. La page de configuration demande les mêmes deux preuves à l'acceptation : le code affiché dans la fenêtre moira, retapé dans la page, puis la vérification Windows Hello au-dessus de cette fenêtre. Elles sont refusées depuis un appel d'outil de Claude Code. Un PIN Windows Hello doit être configuré pour votre compte (Paramètres > Comptes > Options de connexion) : sans lui, la commande est refusée avec `MOIRA-E-NOT-CONFIRMED` et rien n'est fait.

Lancez-les depuis Windows Terminal. Sous Git Bash (mintty), un programme natif n'a pas de console Windows visible : préfixez par `winpty`. Ne les lancez jamais depuis un appel d'outil de Claude Code : la console y est cachée, la commande échoue au bout de 120 s (plan, « Limites connues », confirmation par code recopié).

Autorisées depuis un appel d'outil : `ls` (aussi `ls --size`, qui parcourt chaque dossier portant un droit sous un budget de temps), `trash ls`, `purge`, `config check`, `config ui`, `config ui --stop`, `hook`, `doctor`, ainsi que `rm`, `mktemp`, `paths` et `version`.

## 3. `config.toml`

Sans fichier, la table intégrée s'applique :

```toml
schema = 1

[[location]]
path = "%USERPROFILE%"
mode = "protected"
applies = "self"

[[location]]
path = "~/.claude"
mode = "protected"
applies = "self"

[[location]]
path = "%TEMP%/claude"
mode = "protected"
applies = "tree"

[[location]]
path = "%TEMP%"
mode = "touched"
trash = "none"

[[location]]
path = "~/.agent-scratch"
mode = "touched"
trash = "none"

[default]
mode = "created"
trash = "72h"
```

Clés d'un `[[location]]` : `path`, `mode`, `applies`, `trash`. Une clé inconnue invalide la configuration.

Deux emplacements sur un même dossier physique sont refusés, quelle que soit leur écriture (variable, jonction, lien) et leur mode : le refus nomme les deux entrées avec leur position dans le fichier. Dans `moira config ui`, un tel fichier s'ouvre modifiable avec un bandeau « Incohérence de configuration » et les deux lignes en rouge ; le bandeau suit vos modifications et l'enregistrement reste désactivé tant que l'une des deux lignes n'est pas corrigée ou retirée.

- `mode` : `protected` (aucun droit, jamais supprimé), `touched` (droit accordé sur une création ou une modification constatée), `created` (droit accordé sur une création seulement). Détail : plan § 5.1.
- `applies` : `self` ou `tree`. Pour `touched` et `created`, la portée est toujours le sous-arbre.
- `trash` : `none` (suppression directe) ou une durée de conservation en corbeille, en heures ou en jours (`72h`, `3d`), de 365 jours au plus.
- `[default]` : `mode` et `trash`, tous deux obligatoires.

Table `[rights]`, optionnelle :

```toml
[rights]
duration = "24h"      # de 1h à 30d
renew_grant = false   # true : une écriture constatée prolonge aussi les droits de `grant`
```

Ces deux réglages ne passent jamais par une variable d'environnement.

Exemple : protéger le dossier d'un outil personnel, lui et tout son contenu.

```toml
[[location]]
path = "~/.my-tool"
mode = "protected"
applies = "tree"
```

Ajoutez-le à la suite des emplacements existants. L'ordre compte et fait partie du contenu verrouillé.

### Vérifier et accepter

```bash
moira config check       # état du contenu : accepted, changed ou not yet recorded
moira config ui          # page de configuration locale, temporaire
moira config ui --stop   # arrête la page
moira config accept      # réservé à l'opérateur
```

Le contenu de la configuration est verrouillé : tout changement de mode, de `trash`, d'`applies`, des emplacements, de `[default]` ou de `[rights]` est refusé (`MOIRA-E-CONFIG`) tant que vous n'avez pas lancé `moira config accept` depuis un terminal d'opérateur. `config check` sort en code 1 pour un contenu modifié ou jamais accepté.

Après un enregistrement dans `moira config ui`, moira refuse `rm` et `mktemp` et le hook n'accorde rien tant que `moira config accept` n'a pas été lancé sur une console : faites-le tout de suite après l'enregistrement. La page peut aussi accepter : son bouton « Accepter depuis cette page » ouvre sur le bureau une fenêtre moira qui montre le code (jamais le navigateur), que vous retapez dans la page en 120 secondes, un seul essai par code. Après 3 codes faux ou expirés, la page ne l'offre plus, même après un redémarrage, tant que `moira config accept` n'a pas été lancé sur une console. Elle est refusée quand la page a été lancée depuis un appel d'outil Claude Code : lancez `moira config ui` depuis un terminal.

La page suit la langue du navigateur (français ou anglais, anglais dans les autres cas), avec un sélecteur de langue en haut de la page ; le choix dure le temps de l'onglet et n'est jamais écrit dans l'adresse ni dans `config.toml`.

## 4. Brancher les hooks dans Claude Code

Le binaire et le plugin moira vont ensemble : le binaire fait le travail, le plugin ([VOCSAP/moirai-plug-in](https://github.com/VOCSAP/moirai-plug-in), présent ici comme sous-module `plugin/`) déclare les hooks qui l'appellent. Brancher les hooks avec le plugin ou à la main dans `settings.json` : l'un ou l'autre.

Le code accepte dix événements (`EVENTS` dans `src/observe.rs`) : `PreToolUse`, `PostToolUse`, `PostToolUseFailure`, `PostToolBatch`, `Stop`, `SubagentStop`, `UserPromptSubmit`, `SessionEnd`, `SessionStart`, `SubagentStart`. Tout autre nom est rejeté. `tests/plugin.rs` échoue quand le `hooks.json` du plugin couvre d'autres événements que ceux-ci.

`SessionStart` et `SubagentStart` n'observent rien : ils donnent à l'agent, au début de chaque session (démarrage, reprise, `/clear`, compaction) et de chaque sous-agent, la consigne de pointer `TEMP`, `TMP` et `TMPDIR` vers un dossier `moira mktemp` avant de lancer une commande dont les processus enfants créent des dossiers temporaires (tests, builds, installations) : moira ne voit pas ces créations et `moira rm` les refuserait. Ce sont les deux seuls événements dont le hook écrit sur stdout.

### Avec le plugin

Dans Claude Code :

```
/plugin marketplace add VOCSAP/moirai-plug-in
/plugin install moira@moirai
/reload-plugins
```

`/reload-plugins` charge un plugin tout juste installé sans redémarrer la session.

Mise à jour, après un `cargo install` d'une version qui change les événements : `/plugin marketplace update moirai`, puis `/plugin update moira@moirai` si la nouvelle version n'est pas prise d'elle-même, puis `/reload-plugins`. Le binaire et le plugin se mettent à jour ensemble : `moira doctor` signale des hooks incomplets tant que le plugin n'a pas suivi.

Le plugin pose `"onFailure": "block"` sur `PreToolUse` seulement. Mesuré : quand `moira.exe` manque ou est cassé, chaque appel Write, Edit, MultiEdit, NotebookEdit, Bash et PowerShell est refusé avec `PreToolUse:<Outil> hook error: [moira hook PreToolUse]: failed; blocking because onFailure is "block"`, jusqu'à la réparation du binaire. Les neuf autres événements restent non bloquants.

Un plugin ne peut pas livrer de règles `permissions.deny` ni de règles du mode auto : les règles deny (section 5) et l'exception `soft_deny` du mode auto qui désigne `moira rm` comme voie des suppressions récursives restent des étapes manuelles facultatives, dans votre propre `settings.json`.

Le dépôt du plugin est privé, comme celui-ci pour l'instant : `git clone --recurse-submodules` demande l'accès aux deux. Dans un clone fait sans cette option, lancer `git submodule update --init`.

### À la main, dans `settings.json`

À la place du plugin, mettre les entrées ci-dessous dans `settings.json`.

Matcher des trois événements d'outil (`PreToolUse`, `PostToolUse`, `PostToolUseFailure`) : `Write|Edit|MultiEdit|NotebookEdit|Bash|PowerShell`. Les sept autres portent un matcher vide (`""`).

```json
{
  "hooks": {
    "PreToolUse": [
      { "matcher": "Write|Edit|MultiEdit|NotebookEdit|Bash|PowerShell",
        "hooks": [ { "type": "command", "command": "moira", "args": ["hook", "PreToolUse"], "timeout": 5, "onFailure": "block" } ] }
    ],
    "PostToolUse": [
      { "matcher": "Write|Edit|MultiEdit|NotebookEdit|Bash|PowerShell",
        "hooks": [ { "type": "command", "command": "moira", "args": ["hook", "PostToolUse"], "timeout": 5 } ] }
    ],
    "PostToolUseFailure": [
      { "matcher": "Write|Edit|MultiEdit|NotebookEdit|Bash|PowerShell",
        "hooks": [ { "type": "command", "command": "moira", "args": ["hook", "PostToolUseFailure"], "timeout": 5 } ] }
    ],
    "PostToolBatch": [
      { "matcher": "",
        "hooks": [ { "type": "command", "command": "moira", "args": ["hook", "PostToolBatch"], "timeout": 5 } ] }
    ],
    "Stop": [
      { "matcher": "",
        "hooks": [ { "type": "command", "command": "moira", "args": ["hook", "Stop"], "timeout": 5 } ] }
    ],
    "SubagentStop": [
      { "matcher": "",
        "hooks": [ { "type": "command", "command": "moira", "args": ["hook", "SubagentStop"], "timeout": 5 } ] }
    ],
    "UserPromptSubmit": [
      { "matcher": "",
        "hooks": [ { "type": "command", "command": "moira", "args": ["hook", "UserPromptSubmit"], "timeout": 5 } ] }
    ],
    "SessionEnd": [
      { "matcher": "",
        "hooks": [ { "type": "command", "command": "moira", "args": ["hook", "SessionEnd"], "timeout": 5 } ] }
    ],
    "SessionStart": [
      { "matcher": "",
        "hooks": [ { "type": "command", "command": "moira", "args": ["hook", "SessionStart"], "timeout": 5 } ] }
    ],
    "SubagentStart": [
      { "matcher": "",
        "hooks": [ { "type": "command", "command": "moira", "args": ["hook", "SubagentStart"], "timeout": 5 } ] }
    ]
  }
}
```

Points à savoir :

- **Ligne de commande courte.** L'agent voit la ligne de commande du hook devant chaque raison de refus (`PreToolUse:Bash hook error: [<commande>]: <raison>`, mesuré dans [`docs/probes.md`](docs/probes.md) § 11). Gardez `moira hook <événement>`, sans chemin absolu ni argument en plus.
- **Forme de la commande.** Les `settings.json` de Claude Code acceptent la forme exec (`"command": "moira", "args": ["hook", "PreToolUse"]`), mesurée sur une installation en service ; c'est l'exemple ci-dessus. La forme chaîne `"command": "moira hook PreToolUse"` reste une alternative.
- **`timeout`.** En secondes. 5 suffit : le hook travaille dans un budget de 500 ms par appel (`CALL_BUDGET`, `src/observe.rs`).
- **Ce que `PreToolUse` refuse**, en code 2, raison sur stderr (plan § 11, lot 3a et § 7.2) : une suppression récursive (`rm -r`, `rmdir /s`, `Remove-Item -Recurse`, `find -delete`, `robocopy /MIR` ou `/PURGE`), avec un message qui renvoie vers `moira rm` ; une sous-commande réservée tapée comme commande ; une écriture ou un déplacement sous le dossier de configuration ou de la base ; un déplacement annoncé dont la marque de révocation ne peut pas s'écrire, ou dont la destination est illisible alors qu'un droit pourrait être touché.
- **Tout le reste sort en code 0 sans rien écrire sur stdout.** Un événement inconnu ou un payload illisible ne bloque jamais l'appel.

### Vérifier le câblage

À la fin de l'installation, et après chaque mise à jour du binaire ou du plugin, lancez :

```bash
moira doctor
```

La commande affiche une ligne par contrôle (`ok`, `warn` ou `fail`) et sort en code 1 quand l'un échoue. Elle n'écrit rien, et peut tourner depuis un appel d'outil. Elle signale une compilation `test-hooks`, un `moira.exe` du `PATH` qui n'est pas celui qui tourne, une base absente ou non migrée, une configuration invalide ou non acceptée, des hooks absents, incomplets ou déclarés deux fois (plugin et `settings.json`), des règles `permissions.deny` absentes pour les sous-commandes réservées (un avertissement, elles sont facultatives), et un serveur de la page de configuration qui tient encore un ancien `moira.exe` (il bloque `cargo install` ; arrêtez-le avec `moira config ui --stop`). `moira doctor --json` donne le même résultat sous forme de tableau de `{check, status, detail}`.

## 5. Garde de suppression ou règles deny existantes

Gardez-les. `moira hook` ne les remplace pas (plan § 4 : le garde ne peut être retiré qu'une fois ses refus repris par un autre composant). Faites pointer leur message de refus vers `moira rm <chemin>`, la seule voie de suppression récursive que moira autorise.

Mesuré (Claude Code 2.1.314, sonde en mode headless) : quand un hook `PreToolUse` refuse un appel (code 2, ou JSON `permissionDecision` à `deny`) et qu'une règle `permissions.deny` telle que `Bash(rm -rf:*)` vise le même appel, l'agent ne voit que la raison du hook, jamais le texte générique de la règle. Les règles deny existantes peuvent donc rester. Avec le code 2, la raison s'affiche après la ligne de commande du hook, entre crochets : d'où la ligne de commande courte (§ 4).

## 6. Paragraphe suggéré pour votre `CLAUDE.md`

```markdown
## Suppression et dossiers temporaires

- Suppression récursive d'un dossier : uniquement `moira rm <dossier>`, lancé par l'agent lui-même. Jamais `rm -rf`, `rmdir /s` ni `Remove-Item -Recurse`. Si `moira rm` refuse, laisser le dossier et le nommer dans le rapport, sans chercher d'autre voie de suppression.
- Dossier de travail temporaire : `moira mktemp` (sous Bash : `TMP=$(moira mktemp --format posix)`). Le dossier est déjà enregistré et supprimable par `moira rm`. Un `mkdir` ordinaire donne aussi un droit.
- Copie de dépôt, clone, build ou banc de mutation jetable : sous son propre dossier `moira mktemp`, jamais dans un dossier créé à la racine du profil, ni dans le dossier d'une autre tâche. Un dépôt local se clone par `git clone --no-hardlinks` : sans l'option, les objets du pack sont des liens durs plus anciens que le dossier, et `moira rm` refuse (`MOIRA-E-MOVED-IN`). Aucun lien d'un dossier jetable vers un dossier réel (jonction, lien symbolique, `node_modules` partagé).
- `moira rm` à la fin de la tâche qui a créé le dossier, pas en fin de session : un droit expire (`[rights] duration`, un jour par défaut) et le dossier reste alors sur le disque.
- Un dossier déplacé sous un droit existant bloque `moira rm` jusqu'à un `moira grant` de l'opérateur. Ne pas contourner : le signaler. Pour demander un droit à l'opérateur, donner la commande complète : `moira grant <dossier> --repo <votre dépôt de travail>` (le scope d'un droit est un dépôt, et la console de l'opérateur peut être ouverte n'importe où).
- `moira grant`, `forget`, `config accept`, `db init`, `clock reset`, `trash restore` et `trash adopt` sont réservés à l'opérateur. Ne jamais les lancer, ni `moira hook` à la main.
```

## 7. Retour arrière

Désactivez ou désinstallez le plugin (`/plugin`, ou `/plugin uninstall moira@moirai`), ou retirez les dix entrées `moira hook` de `settings.json` si vous les avez câblées à la main. Rien d'autre ne change : `moira rm` et `moira mktemp` restent des commandes que personne n'appelle, et les dossiers de données peuvent rester. Si vous avez retiré des règles deny au moment de l'activation, restaurez-les d'abord (plan § 11, lot 4).

## 8. Limites connues

Voir [`docs/plan.md`](docs/plan.md), section « Limites connues ». Celles qui concernent l'installation :

- retour à la table par défaut et dossier de configuration supprimé en entier ;
- détection d'appel d'outil contournable par construction, et confirmation par code recopié ;
- payload de hook forgeable et `windows.db` modifiable par un agent ;
- révocation au Pre (C2), copies et déplacements aveugles (C3) : ce que les hooks ne voient pas ;
- garde du Pre (lot 3a) : résidus ;
- cible de latence de `rm` non établie ([`docs/measures.md`](docs/measures.md)).
