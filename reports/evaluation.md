# Evaluation

Written by `make eval`. Do not edit. The method is in [EVAL_PROTOCOL.md](../docs/EVAL_PROTOCOL.md).

The threshold of each ranking keeps 95% of the true positives on the development split. All numbers below are measured on the **test** split. Brackets hold 95% intervals from drawing whole log groups again.

## Alerts

| Split | Alerts | Groups with alerts | False positive on attack logs | False positive on benign logs | Not judged | True positive |
|---|---|---|---|---|---|---|
| dev | 425 | 100 | 164 | 147 | 28 | 86 |
| test | 665 | 103 | 217 | 256 | 71 | 121 |

## All judged alerts

594 alerts, 121 true positives.

| Ranking | PR-AUC | Gain over severity | Gain over rule history | Recall | Volume reduction | Precision | F1 | FP rate | Attack groups kept | Precision at 10 | Precision at 25 | Precision at 50 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| No ranking | 0.204 [0.090, 0.420] | -0.149 [-0.240, -0.046] | -0.212 [-0.294, -0.110] | 100% [100%, 100%] | 0% [0%, 0%] | 20% | 0.34 | 100% | 50/50 | 20% | 20% | 20% |
| Severity | 0.353 [0.229, 0.527] | +0.000 [+0.000, +0.000] | -0.063 [-0.158, +0.021] | 100% [100%, 100%] | 0% [0%, 0%] | 20% | 0.34 | 100% | 50/50 | 41% | 41% | 41% |
| Heuristic | 0.208 [0.105, 0.414] | -0.145 [-0.205, -0.050] | -0.208 [-0.269, -0.113] | 83% [71%, 96%] | 8% [4%, 16%] | 18% | 0.30 | 94% | 47/50 | 20% | 15% | 16% |
| Rule history | 0.416 [0.285, 0.593] | +0.063 [-0.021, +0.158] | +0.000 [+0.000, +0.000] | 99% [97%, 100%] | 43% [19%, 58%] | 36% | 0.53 | 46% | 50/50 | 50% | 32% | 36% |
| Model | 0.619 [0.490, 0.741] | +0.266 [+0.095, +0.416] | +0.203 [+0.022, +0.352] | 97% [92%, 100%] | 53% [19%, 74%] | 42% | 0.59 | 34% | 50/50 | 90% | 72% | 66% |

## False positives from benign logs only

377 alerts, 121 true positives.

| Ranking | PR-AUC | Gain over severity | Gain over rule history | Recall | Volume reduction | Precision | F1 | FP rate | Attack groups kept | Precision at 10 | Precision at 25 | Precision at 50 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| No ranking | 0.321 [0.132, 1.000] | -0.318 [-0.392, +0.000] | -0.380 [-0.421, +0.000] | 100% [100%, 100%] | 0% [0%, 0%] | 32% | 0.49 | 100% | 50/50 | 32% | 32% | 32% |
| Severity | 0.639 [0.376, 1.000] | +0.000 [+0.000, +0.000] | -0.062 [-0.135, +0.016] | 100% [100%, 100%] | 0% [0%, 0%] | 32% | 0.49 | 100% | 50/50 | 80% | 80% | 79% |
| Heuristic | 0.361 [0.152, 1.000] | -0.278 [-0.323, +0.000] | -0.340 [-0.389, +0.000] | 83% [69%, 95%] | 8% [4%, 26%] | 29% | 0.43 | 96% | 47/50 | 30% | 32% | 48% |
| Rule history | 0.701 [0.437, 1.000] | +0.062 [-0.016, +0.135] | +0.000 [+0.000, +0.000] | 99% [97%, 100%] | 50% [0%, 63%] | 63% | 0.77 | 27% | 50/50 | 76% | 58% | 62% |
| Model | 0.976 [0.928, 1.000] | +0.337 [-0.000, +0.585] | +0.275 [-0.000, +0.526] | 97% [92%, 100%] | 63% [2%, 82%] | 85% | 0.90 | 8% | 50/50 | 100% | 100% | 100% |

## False positives from attack logs only

338 alerts, 121 true positives.

| Ranking | PR-AUC | Gain over severity | Gain over rule history | Recall | Volume reduction | Precision | F1 | FP rate | Attack groups kept | Precision at 10 | Precision at 25 | Precision at 50 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| No ranking | 0.358 [0.259, 0.462] | -0.081 [-0.162, -0.025] | -0.149 [-0.269, -0.086] | 100% [100%, 100%] | 0% [0%, 0%] | 36% | 0.53 | 100% | 50/50 | 36% | 36% | 36% |
| Severity | 0.439 [0.331, 0.563] | +0.000 [+0.000, +0.000] | -0.067 [-0.166, +0.009] | 100% [100%, 100%] | 0% [0%, 0%] | 36% | 0.53 | 100% | 50/50 | 46% | 46% | 46% |
| Heuristic | 0.345 [0.261, 0.463] | -0.095 [-0.160, -0.025] | -0.162 [-0.254, -0.090] | 83% [70%, 95%] | 11% [5%, 17%] | 33% | 0.48 | 93% | 47/50 | 30% | 30% | 30% |
| Rule history | 0.507 [0.410, 0.649] | +0.067 [-0.009, +0.166] | +0.000 [+0.000, +0.000] | 99% [97%, 100%] | 21% [16%, 27%] | 45% | 0.62 | 67% | 50/50 | 52% | 37% | 58% |
| Model | 0.625 [0.496, 0.752] | +0.186 [+0.065, +0.295] | +0.119 [-0.015, +0.219] | 97% [92%, 100%] | 24% [16%, 32%] | 46% | 0.62 | 64% | 50/50 | 90% | 72% | 66% |

## Without the low-severity rules

203 alerts, 85 true positives.

| Ranking | PR-AUC | Gain over severity | Gain over rule history | Recall | Volume reduction | Precision | F1 | FP rate | Attack groups kept | Precision at 10 | Precision at 25 | Precision at 50 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| No ranking | 0.419 [0.285, 0.574] | +0.003 [-0.071, +0.041] | -0.015 [-0.158, +0.049] | 100% [100%, 100%] | 0% [0%, 0%] | 42% | 0.59 | 100% | 45/45 | 42% | 42% | 42% |
| Severity | 0.416 [0.281, 0.578] | +0.000 [+0.000, +0.000] | -0.017 [-0.159, +0.064] | 100% [100%, 100%] | 0% [0%, 0%] | 42% | 0.59 | 100% | 45/45 | 41% | 41% | 41% |
| Heuristic | 0.343 [0.213, 0.548] | -0.072 [-0.135, +0.026] | -0.090 [-0.190, -0.020] | 100% [100%, 100%] | 0% [0%, 0%] | 42% | 0.59 | 100% | 45/45 | 20% | 15% | 16% |
| Rule history | 0.433 [0.282, 0.650] | +0.017 [-0.064, +0.159] | +0.000 [+0.000, +0.000] | 92% [82%, 99%] | 10% [5%, 17%] | 43% | 0.58 | 88% | 43/45 | 50% | 32% | 44% |
| Model | 0.644 [0.518, 0.777] | +0.228 [+0.084, +0.378] | +0.211 [+0.007, +0.362] | 86% [72%, 97%] | 35% [17%, 53%] | 55% | 0.67 | 50% | 41/45 | 90% | 72% | 60% |

## Log-cleared alerts counted as false positives

625 alerts, 121 true positives.

| Ranking | PR-AUC | Gain over severity | Gain over rule history | Recall | Volume reduction | Precision | F1 | FP rate | Attack groups kept | Precision at 10 | Precision at 25 | Precision at 50 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| No ranking | 0.194 [0.095, 0.382] | -0.101 [-0.170, -0.010] | -0.145 [-0.217, -0.043] | 100% [100%, 100%] | 0% [0%, 0%] | 19% | 0.32 | 100% | 50/50 | 19% | 19% | 19% |
| Severity | 0.295 [0.190, 0.437] | +0.000 [+0.000, +0.000] | -0.044 [-0.113, +0.014] | 100% [100%, 100%] | 0% [0%, 0%] | 19% | 0.32 | 100% | 50/50 | 30% | 30% | 30% |
| Heuristic | 0.194 [0.101, 0.384] | -0.101 [-0.147, -0.017] | -0.145 [-0.206, -0.050] | 83% [71%, 95%] | 8% [4%, 14%] | 17% | 0.29 | 95% | 47/50 | 20% | 13% | 16% |
| Rule history | 0.339 [0.250, 0.473] | +0.044 [-0.014, +0.113] | +0.000 [+0.000, +0.000] | 99% [97%, 100%] | 41% [17%, 57%] | 33% | 0.49 | 49% | 50/50 | 50% | 20% | 14% |
| Model | 0.504 [0.387, 0.636] | +0.209 [+0.075, +0.341] | +0.165 [+0.039, +0.292] | 97% [92%, 100%] | 51% [18%, 73%] | 38% | 0.55 | 38% | 50/50 | 70% | 60% | 60% |

## Other thresholds

Main view. Recall and volume reduction when the threshold keeps the given share of the true positives on the development split.

| Ranking | 80% on dev | 90% on dev | 95% on dev |
|---|---|---|---|
| No ranking | 100% recall, 0% reduction | 100% recall, 0% reduction | 100% recall, 0% reduction |
| Severity | 100% recall, 0% reduction | 100% recall, 0% reduction | 100% recall, 0% reduction |
| Heuristic | 64% recall, 16% reduction | 79% recall, 10% reduction | 83% recall, 8% reduction |
| Rule history | 93% recall, 55% reduction | 99% recall, 43% reduction | 99% recall, 43% reduction |
| Model | 74% recall, 73% reduction | 88% recall, 66% reduction | 97% recall, 53% reduction |

## Confusion matrices

Main view. Kept alerts are the ones shown.

| Ranking | Attack, kept | Attack, hidden | False positive, kept | False positive, hidden |
|---|---|---|---|---|
| No ranking | 121 | 0 | 473 | 0 |
| Severity | 121 | 0 | 473 | 0 |
| Heuristic | 101 | 20 | 446 | 27 |
| Rule history | 120 | 1 | 216 | 257 |
| Model | 117 | 4 | 160 | 313 |

## Calibration of the model

Brier score 0.106. Giving every alert the share of true positives would score 0.162. Less is better.

| Model score | Alerts | Mean score | Actual true positives |
|---|---|---|---|
| 0% to 20% | 386 | 5% | 3% |
| 20% to 40% | 82 | 30% | 41% |
| 40% to 60% | 61 | 49% | 57% |
| 60% to 80% | 54 | 70% | 54% |
| 80% to 100% | 11 | 84% | 91% |

## By rule technique

Main view. True positives kept, out of all.

| Rule technique | Alerts | True positives | Severity: true positives | Severity: alerts | Heuristic: true positives | Heuristic: alerts | Rule history: true positives | Rule history: alerts | Model: true positives | Model: alerts |
|---|---|---|---|---|---|---|---|---|---|---|
| T1003.001 | 17 | 3 | 3/3 | 17/17 | 3/3 | 17/17 | 3/3 | 17/17 | 3/3 | 17/17 |
| T1021.002 | 8 | 5 | 5/5 | 8/8 | 5/5 | 8/8 | 5/5 | 8/8 | 5/5 | 8/8 |
| T1047 | 19 | 4 | 4/4 | 19/19 | 4/4 | 16/19 | 4/4 | 19/19 | 4/4 | 18/19 |
| T1053.005 | 29 | 23 | 23/23 | 29/29 | 9/23 | 13/29 | 23/23 | 29/29 | 23/23 | 25/29 |
| T1055 | 38 | 18 | 18/18 | 38/38 | 16/18 | 36/38 | 18/18 | 38/38 | 17/18 | 29/38 |
| T1059 | 15 | 0 | 0/0 | 15/15 | 0/0 | 15/15 | 0/0 | 15/15 | 0/0 | 15/15 |
| T1059.001 | 63 | 13 | 13/13 | 63/63 | 11/13 | 57/63 | 13/13 | 63/63 | 13/13 | 55/63 |
| T1070.001 | 1 | 0 | 0/0 | 1/1 | 0/0 | 1/1 | 0/0 | 1/1 | 0/0 | 0/1 |
| T1098 | 4 | 1 | 1/1 | 4/4 | 1/1 | 4/4 | 1/1 | 4/4 | 1/1 | 4/4 |
| T1105 | 90 | 6 | 6/6 | 90/90 | 6/6 | 90/90 | 5/6 | 6/90 | 5/6 | 6/90 |
| T1110 | 6 | 6 | 6/6 | 6/6 | 6/6 | 6/6 | 6/6 | 6/6 | 6/6 | 6/6 |
| T1136.001 | 4 | 2 | 2/2 | 4/4 | 0/2 | 0/4 | 2/2 | 4/4 | 2/2 | 2/4 |
| T1204.002 | 155 | 0 | 0/0 | 155/155 | 0/0 | 155/155 | 0/0 | 2/155 | 0/0 | 9/155 |
| T1218.005 | 8 | 5 | 5/5 | 8/8 | 5/5 | 8/8 | 5/5 | 8/8 | 5/5 | 8/8 |
| T1218.010 | 1 | 1 | 1/1 | 1/1 | 1/1 | 1/1 | 1/1 | 1/1 | 1/1 | 1/1 |
| T1218.011 | 15 | 11 | 11/11 | 15/15 | 11/11 | 15/15 | 11/11 | 15/15 | 10/11 | 14/15 |
| T1490 | 10 | 10 | 10/10 | 10/10 | 10/10 | 10/10 | 10/10 | 10/10 | 10/10 | 10/10 |
| T1543.003 | 21 | 0 | 0/0 | 21/21 | 0/0 | 5/21 | 0/0 | 0/21 | 0/0 | 16/21 |
| T1546.015 | 5 | 0 | 0/0 | 5/5 | 0/0 | 5/5 | 0/0 | 5/5 | 0/0 | 1/5 |
| T1547.001 | 21 | 4 | 4/4 | 21/21 | 4/4 | 21/21 | 4/4 | 21/21 | 3/4 | 7/21 |
| T1562.001 | 8 | 4 | 4/4 | 8/8 | 4/4 | 8/8 | 4/4 | 8/8 | 4/4 | 7/8 |
| T1569.002 | 8 | 4 | 4/4 | 8/8 | 4/4 | 8/8 | 4/4 | 8/8 | 4/4 | 8/8 |
| T1574.001 | 48 | 1 | 1/1 | 48/48 | 1/1 | 48/48 | 1/1 | 48/48 | 1/1 | 11/48 |

## By data source

Main view. True positives kept, out of all.

| Data source | Alerts | True positives | Severity: true positives | Severity: alerts | Heuristic: true positives | Heuristic: alerts | Rule history: true positives | Rule history: alerts | Model: true positives | Model: alerts |
|---|---|---|---|---|---|---|---|---|---|---|
| evtx_attack_samples | 97 | 37 | 37/37 | 97/97 | 35/37 | 91/97 | 37/37 | 79/97 | 35/37 | 75/97 |
| evtx_baseline | 256 | 0 | 0/0 | 256/256 | 0/0 | 245/256 | 0/0 | 70/256 | 0/0 | 21/256 |
| otrf | 124 | 12 | 12/12 | 124/124 | 12/12 | 120/124 | 12/12 | 88/124 | 11/12 | 75/124 |
| splunk_attack_data | 117 | 72 | 72/72 | 117/117 | 54/72 | 91/117 | 71/72 | 99/117 | 71/72 | 106/117 |
