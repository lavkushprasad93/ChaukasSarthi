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

An alert is a true positive if its rule's technique matches a technique of the file it fired on. A
technique also matches its own parent or sub-technique, so T1110 matches T1110.003, but T1218.005
does not match T1218.011. Any other alert is a false positive, including every alert on a benign
file.

Two kinds of alert on attack files are not judged, because neither answer can be justified:

- Alerts on files with no known technique (`label_basis` is `none`).
- "Log cleared" alerts on files that are not labelled with log clearing. The log really was cleared,
  but by the person preparing the recording. M5 also reports results with these counted as false
  positives. On benign files they always count as false positives.

`src/soc_copilot/eval/labels.py` implements this rule.

## Split rule

Train and test are split by `group`, never by event or alert. EVTX-ATTACK-SAMPLES files of the same
technique share a group, because they come from one author's lab and are often near-duplicates.

`labels.csv` assigns each group to `dev` or `test`. Groups with the same label and techniques are put
in hash order and dealt out alternately, so both splits hold about half of every technique. A
technique with a single group is in one split only.

## Rule changes

Rules are written from knowledge of the technique and may be improved by looking at the `dev` split.
Never change a rule because of a result on the `test` split. `make detect` prints `dev` counts only
for that reason. Known gaps and false positives belong in the rules catalog.

The split was introduced in M4. Before that, the five M3 rules had been run on all files, and their
counts and missed files had been looked at. The `test` split is therefore not completely unseen for
them.

## Known limits

- **File-level labels.** An attack file also contains normal background activity. A rule that fires
  on that activity counts as a true positive if its technique happens to match.
- **Inferred labels.** EVTX-ATTACK-SAMPLES publishes tactic folders, not techniques. The mapping was
  made for this project from file names and has not been independently reviewed. Report its results
  separately from the sources with their own metadata.
- **Mixed attacks.** Attack files often contain steps of other techniques, such as the encoded
  PowerShell that started the attack. A rule that finds such a step counts as a false positive
  because the file is labelled with another technique. False positives on attack files are therefore
  overstated; the ones on benign files are not.
- **Selection bias.** Splunk files were chosen for techniques the rules target, so they say nothing
  about techniques the rules miss. OTRF and EVTX-ATTACK-SAMPLES were not filtered that way.
- **Missing files.** Microsoft Defender blocks some logs because they contain malicious script text.
  They are listed in `data/manifest_excluded.csv`. All but four are Empire datasets, so
  encoded-PowerShell attacks are under-represented.
- **Simulated data.** All attacks ran in labs, and the benign logs are clean machines with light use.
  False-positive rates in a real network will be higher.
