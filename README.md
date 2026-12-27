# audit2timesketch

Petit outil simple permettant de convertit des logs Linux **auditd** (`audit.log`) en **CSV**, importable directement dans **Timesketch**.

## TODO

**Prochaine étape : traitement de plusieurs machines sans node.**

Aujourd'hui, les événements sont regroupés par `(timestamp, serial, node)`. Si plusieurs fichiers de machines différentes n'ont pas de `node=` et qu'aucun node distinct n'est donné, deux événements de machines différentes ayant le même horodatage et le même numéro de série sont fusionnés en une seule ligne, sans avertissement. C'est le même problème si `--node NOM` est appliqué à plusieurs machines.

## Fonctionnalités

- Regroupe les enregistrements d'un même événement (SYSCALL, EXECVE, PATH, PROCTITLE…) en une seule ligne.
- Décode les champs hexadécimaux et reconstruit la ligne de commande complète (colonne `cmdline`).
- Résume les fichiers concernés dans une colonne `paths` et décode les adresses réseau (colonne `saddr`).
- Traduit les syscalls x86_64 courants (`59` devient `execve`).
- Gère le format ENRICHED : les noms (`UID="root"`…) vont dans des colonnes `*_txt`.
- Recolle les lignes coupées (export ou copier-coller depuis un terminal).
- Accepte plusieurs fichiers, plusieurs machines, des motifs glob, des `.gz` et l'entrée standard.
- Détecte la colonne `node` si elle existe, permet de la préciser, et sinon la propose sans l'imposer.
- Peut limiter le nombre de colonnes : les champs en trop vont dans une colonne `extra`, sans perte de données.
- Produit les colonnes requises par Timesketch : `message`, `datetime` (en UTC) et `timestamp_desc`.

## Installation

Python 3.7 ou plus récent suffit, sans aucune dépendance.

```bash
chmod +x audit2timesketch.py
```

## Utilisation

```bash
# CSV complet : une colonne par champ
python3 audit2timesketch.py audit.log -o audit.csv

# CSV pour Timesketch : 100 colonnes au maximum
python3 audit2timesketch.py /var/log/audit/audit.log* -o audit.csv --timesketch

# Logs sans node= : préciser le nom de la machine
python3 audit2timesketch.py audit.log -o audit.csv --timesketch --node srv-web01

# Plusieurs machines sans node= : nom déduit du fichier ou du dossier
python3 audit2timesketch.py collecte/*/audit.log* -o tout.csv --timesketch --node-from-filename

# Depuis l'entrée standard
zcat audit.log.*.gz | python3 audit2timesketch.py - -o audit.csv
```

Le CSV obtenu s'importe dans Timesketch via **Add timeline**, ou en ligne de commande :

```bash
timesketch_importer --sketch_id 1 --timeline_name auditd_srv01 audit.csv
```

## Options

| Option | Description |
|---|---|
| `-o FICHIER` | Fichier de sortie (par défaut : sortie standard). |
| `--timesketch` | Préréglage Timesketch : 100 colonnes au maximum et séparateur virgule. |
| `--max-columns N` | Limite le nombre de colonnes (minimum 8). Le reste va dans `extra`. |
| `--keep a,b` | Champs à toujours garder dans leur propre colonne. |
| `-d SEP` | Séparateur CSV (`,` par défaut, `tab`, `';'`…). |
| `--node NOM` | Nom de machine pour les lignes sans `node=`. |
| `--node-from-filename` | Déduit le node du nom du fichier (`web01_audit.log` donne `web01`) ou du dossier parent (`srv02/audit.log` donne `srv02`). |
| `--force-node` | Remplace aussi les `node=` existants. |
| `--no-prompt` | Ne propose pas de saisir un node. |
| `--no-join` | Ne recolle pas les lignes coupées. |
| `-v` | Affiche la progression et un résumé. |
| `--debug` | Détail ligne par ligne (à combiner avec `--max-lines N` et `--log-file FICHIER`). |

## Précisions

- **Plusieurs machines.** Chaque machine doit avoir un node distinct (`node=` dans les logs ou `--node-from-filename`). N'utilisez pas `--node` sur les fichiers de plusieurs machines : elles porteraient toutes le même nom, et des événements de machines différentes pourraient être fusionnés.
- **Limite Timesketch.** OpenSearch limite un index à 1000 champs, et les timelines d'un même sketch peuvent partager un index. Utilisez donc toujours `--timesketch`, et descendez à `--max-columns 50` si vous importez beaucoup de machines dans le même sketch.
- **Mémoire.** Tout est chargé en mémoire. Pour de très gros volumes, générez un CSV par machine.
- **Messages.** Les messages du script sont en anglais et vont sur la sortie d'erreur : ils ne se mélangent jamais au CSV.