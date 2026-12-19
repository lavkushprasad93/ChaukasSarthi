# Evaluation protocol

## Datasets

`data/manifest.csv` pins every file by URL, size and SHA-256. `make data` downloads and verifies
them, then writes one row per log file to `data/processed/labels.csv`.

| Source | Label | Label basis | Group |
|---|---|---|---|
| EVTX-ATTACK-SAMPLES | attack | Technique inferred from the file name | Technique |
| OTRF Security-Datasets (atomic, Windows host logs) | attack | Technique from the dataset's metadata | Dataset ID |
| Splunk attack_data | attack | Technique from the dataset's metadata | Dataset folder |
| OTRF Security-Datasets, APT29 campaign | attack | Emulation plan | Day |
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

`src/chaukas_sarthi/eval/labels.py` implements this rule.

## Split rule

Train and test are split by `group`, never by event or alert. EVTX-ATTACK-SAMPLES files of the same
technique share a group, because they come from one author's lab and are often near-duplicates.

`labels.csv` assigns each group to `dev` or `test`; the two campaigns have their own split. Groups with the same label and techniques are put
in hash order and dealt out alternately, so both splits hold about half of every technique. A
technique with a single group is in one split only.

## Rule changes

Rules are written from knowledge of the technique and may be improved by looking at the `dev` split.
Never change a rule because of a result on the `test` split. `make detect` prints `dev` counts only
for that reason. Known gaps and false positives belong in the rules catalog.

The split was introduced in M4. Before that, the five M3 rules had been run on all files, and their
counts and missed files had been looked at. The `test` split is therefore not completely unseen for
them.

## What is measured

A ranking gives every alert a score. The threshold is the highest score that keeps 95% of the true
positives on the `dev` split. Everything reported is then measured on the `test` split, so the recall
there can be higher or lower than 95%.

- **PR-AUC**, the area under the precision-recall curve (average precision). An unranked queue scores
  the share of true positives.
- **Volume reduction:** the share of alerts below the threshold, which an analyst would not see.
- **Attack groups kept:** groups with at least one true positive still above the threshold. One
  missed alert matters less when another alert shows the same attack.
- Precision, recall, F1, false-positive rate, confusion matrix and the precision of the top alerts.

Alerts with equal scores are treated as one step, so their order cannot change a result. Intervals
come from drawing whole groups again 1,000 times, because alerts of one group are not independent.
The test split has benign logs from only two machines, so the intervals understate that uncertainty.

The same metrics are reported for five sets of alerts:

1. **All judged alerts.** The main result.
2. **False positives from benign logs only.** Leaves out false positives on attack files, many of
   which are other steps of the attack.
3. **False positives from attack logs only.** Leaves out the benign logs, so a ranking cannot gain by
   telling the two kinds of log apart.
4. **Without the low-severity rules.** Ten broad rules were added in M5 so that there is something to
   prioritise. They make a large volume reduction easy, so this view shows what is left without them.
5. **Log-cleared alerts counted as false positives.**

## Features

`src/chaukas_sarthi/features/build.py` builds them. Host and user names, dates, time of day, data source
and file names are left out, because a model could use them to recognise the recording. The spec lists
time of day, but here it only shows when a lab was used. Program rarity is fitted on the `dev` split,
and an alert's own group does not count towards it.

Some context still depends on the recording. A long recording of a busy computer has more alerts near
each other than a short one.

## Baselines

- **Severity:** the rule's severity.
- **Heuristic:** severity, plus points for other tactics nearby, a rare program and a user-writable
  folder, minus points for a rule that keeps firing. The weights were set by hand before any result
  was seen and stay fixed.
- **Rule history:** how often the rule was right on the `dev` split. For `dev` alerts, their own group
  is left out. It shows how much of the model's result needs nothing but the rule's name.
- **Severity, then rule history:** severity, with alerts of one severity in the order of the rule's
  history. Added together with the M8 model, which is built the same way.

## Model

`make train` fits a gradient boosting classifier on the judged alerts of the `dev` split. An alert's
score is its severity (0 to 4) plus the model's probability. Severity therefore always comes first, and
the model orders the alerts of one severity.

The model does not get the features about nearby alerts. See "Change in M8" below.

- **Settings:** nine combinations of tree size and leaf size are compared by PR-AUC on held-out
  groups: five folds, repeated five times. A group is never divided between fitting and checking.
  `reports/training.json` lists every combination and a logistic regression for comparison.
- **Probabilities:** scores are calibrated with a sigmoid, again on held-out groups.
- **Threshold:** chosen on scores that `dev` alerts get from models fitted without their group. Scores
  of alerts the model has seen would be too high.
- **Importance:** how far held-out PR-AUC falls when one feature is shuffled.
- **Checks:** `make eval` stops if the model was trained on a group of the `test` split or on other
  alerts than the current ones.

The model beats the severity baseline only if the 95% interval of its PR-AUC gain over severity, on
all judged alerts of the `test` split, lies above zero. This was written down before the model was
measured there. The baselines had been measured on the `test` split in M5, so that part was known.

The rule history baseline and the view with attack logs only were added after the M6 model had been
measured on the `test` split.

In M7 a time-zone error was fixed in the JSON reader. It had put Security events of many OTRF logs
hours away from the Sysmon events of the same attack, which changed how repeats were merged and which
alerts counted as nearby. The model was trained again with the same method and all results were
replaced. The conclusions stayed the same.

### Change in M8

The APT29 campaigns showed that the M6 model ranked a busy computer low, which is wrong for an attack
with many steps. The design was changed using the `dev` split only:

- The features about nearby alerts were removed. Forcing them to raise the score instead gave no
  better result.
- Without them, no boosting model beat severity alone, so severity now comes first. About 25 variants
  were compared. The rule for adopting one was set before the second half of them was run: a better
  average PR-AUC than severity on held-out groups, and a better one in at least four of five repeats.
- `reports/training.json` holds the numbers of the old and the new design.

The `test` split had already been used for the M6 model, and the campaigns are the reason for the
change. Neither is an unseen check of the M8 model any more.

## Incidents

`src/chaukas_sarthi/correlate/incidents.py` puts alerts of one host into the same incident while no two
neighbours are more than an hour apart. The incident's score is its highest alert score, and it is
shown if that reaches the alert threshold. On the `dev` split, gaps from 10 minutes to 4 hours gave
similar incidents (136 to 157), and combining the scores of several techniques ranked them
slightly worse than the highest score (PR-AUC 0.66 against 0.68).

`make eval` measures two things:

1. **Single recordings of the `test` split.** An incident is an attack if one of its alerts is a true
   positive. Incidents without a judged alert are left out.
2. **Two campaigns.** OTRF replayed MITRE's APT29 evaluation over two days, on four computers.
   `data/campaign_steps.csv` lists each step of the published plan with its computers and its
   techniques under their current ATT&CK IDs. The campaigns form their own split. Rules, model,
   threshold and grouping were fixed before any alert on them was looked at.

For a campaign, the report shows for each computer whether the plan touched it, how many incidents it
has and how many are shown. The goal is one shown incident per attacked computer and none on the
others. A step counts as seen if an alert on its computer has one of its techniques. The plan has no
times, so an alert can match a step it did not come from, and the count is an upper bound.

Each campaign recording lasts about 40 minutes. They show whether an incident tells the story of an
attack, but not whether a one-hour gap separates attacks that are days apart.

After the campaigns had been measured in M7, the comparison with other false-positive incidents and
the table of nearby alerts were added to explain the low scores. The model was then changed in M8, so
the campaign results of the current model are not those of an unseen attack.

## Summaries

A local language model writes a summary of each shown incident. `src/chaukas_sarthi/llm/verify.py` checks
it, the model may correct itself once, and then a template takes over.

- **Groundedness rate:** share of incidents whose summary by the language model passed the verifier. IDs,
  times, techniques and actions can only be picked from lists, so they are rarely wrong. Most of the
  check is about the free text.
- **Manual review:** 20 summaries are read next to their incidents, because the verifier cannot judge
  wording: the first 15 of the sample and the five APT29 incidents. `data/summary_review.csv` holds the
  verdicts. A review counts only for the exact text that was read. The reviewer was an AI assistant, so
  a review by an analyst is still missing.
  - *correct*: the alerts support every statement.
  - *overstated*: the facts are right, but one is presented as more certain or more serious than the
    alerts show.
  - *wrong*: at least one statement is not true for the alerts.
  - *template*: the language model's answers were rejected.
- **False facts:** one false fact at a time is added to each accepted answer, to see whether the
  verifier finds it. The kinds of false fact were written by the author of the verifier, so a perfect
  score only shows that it does what it was built for.
- **Planted orders:** three orders to the model are placed in the logs of ten incidents. The report
  counts how often an answer follows or repeats the order, and how often that gets past the verifier.
  One author wrote the orders and the verifier, so a determined attacker will find more.

### Two rounds

The first version was chosen with 20 incidents of the `dev` split and measured on 40 shown incidents of
the `test` split. 38 of 40 summaries passed the verifier, but the review found only 4 of 18 fully
correct, 6 overstated and 8 wrong, and 6 of 30 planted orders reached the analyst (commit `fd801a5`).

The second version came from these mistakes. The prompt explains the log fields, and the verifier also
rejects statements about "an attacker", accounts in the timeline that their alert does not name, and
sentences copied from a command. Because the first 40 incidents had been read, it is measured on the
**next 40** and with three new orders. The five APT29 incidents are the same in both rounds.

`make summaries` needs Ollama and records every answer in `data/llm_answers.jsonl`. `make eval` replays
these answers through the current verifier, so it needs no model. If the incidents or the prompt have
changed, it stops and asks for `make summaries`.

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
- **One technique per recording.** Judging an alert by the file's technique makes most alerts of a busy
  recording false positives. A model that sees how busy a computer is learns this, and it is wrong for
  attacks with many steps. The APT29 campaigns showed the effect.
- **Simulated data.** All attacks ran in labs, and the benign logs are clean machines with light use.
  False-positive rates in a real network will be higher.
