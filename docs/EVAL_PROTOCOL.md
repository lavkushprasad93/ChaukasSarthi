# Evaluation protocol

## Datasets

`data/manifest.csv` pins every file by URL, size and SHA-256. `make data` downloads and verifies
them, then writes one row per log file to `data/processed/labels.csv`.

| Source | Label | Label basis | Group |
|---|---|---|---|
| EVTX-ATTACK-SAMPLES | attack | Technique inferred from the file name | Technique |
| OTRF Security-Datasets (atomic, Windows host logs) | attack | Technique from the dataset's metadata | Dataset ID |
| Splunk attack_data | attack | Technique from the dataset's metadata | Dataset folder |
| Nextron evtx-baseline (Windows 7, 10, Server 2022, Server 2022 AD) | benign | Clean virtual machines | Machine |

Splunk attack_data holds about 4 GB of Windows XML logs. Only files up to 5 MB whose technique is
covered by a planned rule are used.

## Labelling rule

An alert is a true positive if its rule's technique matches a technique of the file it fired on.
Any other alert is a false positive, including every alert on a benign file.

Alerts on attack files with no known technique (`label_basis` is `none`) are left out of the
metrics, because neither answer can be justified.

How a parent technique matches its sub-techniques (T1218 and T1218.011) is decided in M5.

## Split rule

Train and test are split by `group`, never by event or alert. EVTX-ATTACK-SAMPLES files of the same
technique share a group, because they come from one author's lab and are often near-duplicates.

## Rule changes

Rules are written from knowledge of the technique, not adjusted to score well here. After a rule has
run on these datasets, change it only to fix a defect, and record the change in the changelog. Its
known gaps and false positives belong in the rules catalog.

## Known limits

- **File-level labels.** An attack file also contains normal background activity. A rule that fires
  on that activity counts as a true positive if its technique happens to match.
- **Inferred labels.** EVTX-ATTACK-SAMPLES publishes tactic folders, not techniques. The mapping was
  made for this project from file names and has not been independently reviewed. Report its results
  separately from the sources with their own metadata.
- **Selection bias.** Splunk files were chosen for techniques the rules target, so they say nothing
  about techniques the rules miss. OTRF and EVTX-ATTACK-SAMPLES were not filtered that way.
- **Missing files.** Microsoft Defender blocks some logs because they contain malicious script text.
  They are listed in `data/manifest_excluded.csv`. All but four are Empire datasets, so
  encoded-PowerShell attacks are under-represented.
- **Simulated data.** All attacks ran in labs, and the benign logs are clean machines with light use.
  False-positive rates in a real network will be higher.
