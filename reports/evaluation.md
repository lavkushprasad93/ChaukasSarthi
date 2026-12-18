# Evaluation

Written by `make eval`. Do not edit. The method is in [EVAL_PROTOCOL.md](../docs/EVAL_PROTOCOL.md).

The threshold of each ranking keeps 95% of the true positives on the development split. All numbers below are measured on the **test** split. Brackets hold 95% intervals from drawing whole log groups again.

## Alerts

| Split | Alerts | Groups with alerts | False positive on attack logs | False positive on benign logs | Not judged | True positive |
|---|---|---|---|---|---|---|
| dev | 440 | 100 | 174 | 147 | 28 | 91 |
| test | 684 | 103 | 235 | 256 | 71 | 122 |

## All judged alerts

613 alerts, 122 true positives.

| Ranking | PR-AUC | Recall | Volume reduction | Precision | F1 | FP rate | Attack groups kept | Precision at 10 | Precision at 25 | Precision at 50 |
|---|---|---|---|---|---|---|---|---|---|---|
| No ranking | 0.199 [0.090, 0.405] | 100% [100%, 100%] | 0% [0%, 0%] | 20% | 0.33 | 100% | 50/50 | 20% | 20% | 20% |
| Severity | 0.346 [0.227, 0.513] | 100% [100%, 100%] | 0% [0%, 0%] | 20% | 0.33 | 100% | 50/50 | 40% | 40% | 40% |
| Heuristic | 0.208 [0.105, 0.409] | 84% [71%, 96%] | 8% [5%, 16%] | 18% | 0.30 | 94% | 47/50 | 20% | 16% | 16% |

## False positives from benign logs only

378 alerts, 122 true positives.

| Ranking | PR-AUC | Recall | Volume reduction | Precision | F1 | FP rate | Attack groups kept | Precision at 10 | Precision at 25 | Precision at 50 |
|---|---|---|---|---|---|---|---|---|---|---|
| No ranking | 0.323 [0.133, 1.000] | 100% [100%, 100%] | 0% [0%, 0%] | 32% | 0.49 | 100% | 50/50 | 32% | 32% | 32% |
| Severity | 0.643 [0.381, 1.000] | 100% [100%, 100%] | 0% [0%, 0%] | 32% | 0.49 | 100% | 50/50 | 80% | 80% | 79% |
| Heuristic | 0.366 [0.158, 1.000] | 84% [69%, 95%] | 8% [4%, 26%] | 29% | 0.43 | 96% | 47/50 | 30% | 32% | 48% |

## Without the low-severity rules

210 alerts, 86 true positives.

| Ranking | PR-AUC | Recall | Volume reduction | Precision | F1 | FP rate | Attack groups kept | Precision at 10 | Precision at 25 | Precision at 50 |
|---|---|---|---|---|---|---|---|---|---|---|
| No ranking | 0.410 [0.280, 0.558] | 100% [100%, 100%] | 0% [0%, 0%] | 41% | 0.58 | 100% | 45/45 | 41% | 41% | 41% |
| Severity | 0.407 [0.272, 0.565] | 100% [100%, 100%] | 0% [0%, 0%] | 41% | 0.58 | 100% | 45/45 | 40% | 40% | 40% |
| Heuristic | 0.342 [0.212, 0.542] | 100% [100%, 100%] | 0% [0%, 0%] | 41% | 0.58 | 100% | 45/45 | 20% | 16% | 16% |

## Log-cleared alerts counted as false positives

644 alerts, 122 true positives.

| Ranking | PR-AUC | Recall | Volume reduction | Precision | F1 | FP rate | Attack groups kept | Precision at 10 | Precision at 25 | Precision at 50 |
|---|---|---|---|---|---|---|---|---|---|---|
| No ranking | 0.189 [0.094, 0.371] | 100% [100%, 100%] | 0% [0%, 0%] | 19% | 0.32 | 100% | 50/50 | 19% | 19% | 19% |
| Severity | 0.291 [0.190, 0.429] | 100% [100%, 100%] | 0% [0%, 0%] | 19% | 0.32 | 100% | 50/50 | 30% | 30% | 30% |
| Heuristic | 0.198 [0.103, 0.391] | 84% [71%, 95%] | 8% [4%, 14%] | 17% | 0.28 | 94% | 47/50 | 20% | 15% | 16% |

## Other thresholds

Main view. Recall and volume reduction when the threshold keeps the given share of the true positives on the development split.

| Ranking | 80% on dev | 90% on dev | 95% on dev |
|---|---|---|---|
| No ranking | 100% recall, 0% reduction | 100% recall, 0% reduction | 100% recall, 0% reduction |
| Severity | 100% recall, 0% reduction | 100% recall, 0% reduction | 100% recall, 0% reduction |
| Heuristic | 65% recall, 18% reduction | 78% recall, 11% reduction | 84% recall, 8% reduction |

## Confusion matrices

Main view. Kept alerts are the ones shown.

| Ranking | Attack, kept | Attack, hidden | False positive, kept | False positive, hidden |
|---|---|---|---|---|
| No ranking | 122 | 0 | 491 | 0 |
| Severity | 122 | 0 | 491 | 0 |
| Heuristic | 102 | 20 | 461 | 30 |

## By rule technique

Main view. True positives kept, out of all.

| Rule technique | Alerts | True positives | Severity: true positives | Severity: alerts | Heuristic: true positives | Heuristic: alerts |
|---|---|---|---|---|---|---|
| T1003.001 | 17 | 3 | 3/3 | 17/17 | 3/3 | 17/17 |
| T1021.002 | 8 | 5 | 5/5 | 8/8 | 5/5 | 8/8 |
| T1047 | 19 | 4 | 4/4 | 19/19 | 4/4 | 16/19 |
| T1053.005 | 29 | 23 | 23/23 | 29/29 | 9/23 | 13/29 |
| T1055 | 38 | 18 | 18/18 | 38/38 | 16/18 | 36/38 |
| T1059 | 18 | 0 | 0/0 | 18/18 | 0/0 | 18/18 |
| T1059.001 | 66 | 13 | 13/13 | 66/66 | 11/13 | 60/66 |
| T1070.001 | 1 | 0 | 0/0 | 1/1 | 0/0 | 1/1 |
| T1098 | 4 | 1 | 1/1 | 4/4 | 1/1 | 4/4 |
| T1105 | 91 | 6 | 6/6 | 91/91 | 6/6 | 91/91 |
| T1110 | 6 | 6 | 6/6 | 6/6 | 6/6 | 6/6 |
| T1136.001 | 4 | 2 | 2/2 | 4/4 | 0/2 | 0/4 |
| T1204.002 | 166 | 0 | 0/0 | 166/166 | 0/0 | 166/166 |
| T1218.005 | 9 | 6 | 6/6 | 9/9 | 6/6 | 9/9 |
| T1218.010 | 1 | 1 | 1/1 | 1/1 | 1/1 | 1/1 |
| T1218.011 | 15 | 11 | 11/11 | 15/15 | 11/11 | 15/15 |
| T1490 | 10 | 10 | 10/10 | 10/10 | 10/10 | 10/10 |
| T1543.003 | 21 | 0 | 0/0 | 21/21 | 0/0 | 5/21 |
| T1546.015 | 5 | 0 | 0/0 | 5/5 | 0/0 | 5/5 |
| T1547.001 | 21 | 4 | 4/4 | 21/21 | 4/4 | 21/21 |
| T1562.001 | 8 | 4 | 4/4 | 8/8 | 4/4 | 5/8 |
| T1569.002 | 8 | 4 | 4/4 | 8/8 | 4/4 | 8/8 |
| T1574.001 | 48 | 1 | 1/1 | 48/48 | 1/1 | 48/48 |

## By data source

Main view. True positives kept, out of all.

| Data source | Alerts | True positives | Severity: true positives | Severity: alerts | Heuristic: true positives | Heuristic: alerts |
|---|---|---|---|---|---|---|
| evtx_attack_samples | 97 | 37 | 37/37 | 97/97 | 35/37 | 91/97 |
| evtx_baseline | 256 | 0 | 0/0 | 256/256 | 0/0 | 245/256 |
| otrf | 143 | 13 | 13/13 | 143/143 | 13/13 | 136/143 |
| splunk_attack_data | 117 | 72 | 72/72 | 117/117 | 54/72 | 91/117 |
