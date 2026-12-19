# Evaluation

Written by `make eval`. Do not edit. The method is in [EVAL_PROTOCOL.md](../docs/EVAL_PROTOCOL.md).

The threshold of each ranking keeps 95% of the true positives on the development split. All numbers below are measured on the **test** split. Brackets hold 95% intervals from drawing whole log groups again. The lookup table is the ranking "Severity, then rule history".

## Alerts

| Split | Alerts | Groups with alerts | False positive on attack logs | False positive on benign logs | Not judged | True positive |
|---|---|---|---|---|---|---|
| dev | 425 | 100 | 164 | 147 | 28 | 86 |
| test | 665 | 103 | 217 | 256 | 71 | 121 |

## All judged alerts

594 alerts, 121 true positives.

| Ranking | PR-AUC | Gain over severity | Gain over lookup table | Recall | Volume reduction | Precision | F1 | FP rate | Attack groups kept | Precision at 10 | Precision at 25 | Precision at 50 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| No ranking | 0.204 [0.090, 0.420] | -0.149 [-0.240, -0.046] | -0.226 [-0.333, -0.096] | 100% [100%, 100%] | 0% [0%, 0%] | 20% | 0.34 | 100% | 50/50 | 20% | 20% | 20% |
| Severity | 0.353 [0.229, 0.527] | +0.000 [+0.000, +0.000] | -0.077 [-0.141, -0.029] | 100% [100%, 100%] | 0% [0%, 0%] | 20% | 0.34 | 100% | 50/50 | 41% | 41% | 41% |
| Heuristic | 0.208 [0.105, 0.414] | -0.145 [-0.205, -0.050] | -0.222 [-0.295, -0.105] | 83% [71%, 96%] | 8% [4%, 16%] | 18% | 0.30 | 94% | 47/50 | 20% | 15% | 16% |
| Rule history | 0.416 [0.285, 0.593] | +0.063 [-0.021, +0.158] | -0.014 [-0.080, +0.052] | 99% [97%, 100%] | 43% [19%, 58%] | 36% | 0.53 | 46% | 50/50 | 50% | 32% | 36% |
| Severity, then rule history | 0.430 [0.301, 0.608] | +0.077 [+0.029, +0.141] | +0.000 [+0.000, +0.000] | 99% [97%, 100%] | 43% [19%, 58%] | 36% | 0.53 | 46% | 50/50 | 50% | 32% | 42% |
| Severity, then model | 0.444 [0.316, 0.617] | +0.092 [+0.026, +0.155] | +0.014 [-0.036, +0.062] | 99% [97%, 100%] | 40% [14%, 55%] | 34% | 0.50 | 50% | 50/50 | 50% | 60% | 42% |

## False positives from benign logs only

377 alerts, 121 true positives.

| Ranking | PR-AUC | Gain over severity | Gain over lookup table | Recall | Volume reduction | Precision | F1 | FP rate | Attack groups kept | Precision at 10 | Precision at 25 | Precision at 50 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| No ranking | 0.321 [0.132, 1.000] | -0.318 [-0.392, +0.000] | -0.434 [-0.482, +0.000] | 100% [100%, 100%] | 0% [0%, 0%] | 32% | 0.49 | 100% | 50/50 | 32% | 32% | 32% |
| Severity | 0.639 [0.376, 1.000] | +0.000 [+0.000, +0.000] | -0.116 [-0.169, +0.000] | 100% [100%, 100%] | 0% [0%, 0%] | 32% | 0.49 | 100% | 50/50 | 80% | 80% | 79% |
| Heuristic | 0.361 [0.152, 1.000] | -0.278 [-0.323, +0.000] | -0.394 [-0.432, +0.000] | 83% [69%, 95%] | 8% [4%, 26%] | 29% | 0.43 | 96% | 47/50 | 30% | 32% | 48% |
| Rule history | 0.701 [0.437, 1.000] | +0.062 [-0.016, +0.135] | -0.054 [-0.097, +0.000] | 99% [97%, 100%] | 50% [0%, 63%] | 63% | 0.77 | 27% | 50/50 | 76% | 58% | 62% |
| Severity, then rule history | 0.755 [0.498, 1.000] | +0.116 [-0.000, +0.169] | +0.000 [+0.000, +0.000] | 99% [97%, 100%] | 50% [0%, 63%] | 63% | 0.77 | 27% | 50/50 | 76% | 66% | 80% |
| Severity, then model | 0.770 [0.512, 1.000] | +0.131 [-0.000, +0.185] | +0.015 [-0.016, +0.042] | 99% [97%, 100%] | 47% [0%, 61%] | 60% | 0.75 | 31% | 50/50 | 80% | 80% | 82% |

## False positives from attack logs only

338 alerts, 121 true positives.

| Ranking | PR-AUC | Gain over severity | Gain over lookup table | Recall | Volume reduction | Precision | F1 | FP rate | Attack groups kept | Precision at 10 | Precision at 25 | Precision at 50 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| No ranking | 0.358 [0.259, 0.462] | -0.081 [-0.162, -0.025] | -0.141 [-0.262, -0.070] | 100% [100%, 100%] | 0% [0%, 0%] | 36% | 0.53 | 100% | 50/50 | 36% | 36% | 36% |
| Severity | 0.439 [0.331, 0.563] | +0.000 [+0.000, +0.000] | -0.059 [-0.127, -0.021] | 100% [100%, 100%] | 0% [0%, 0%] | 36% | 0.53 | 100% | 50/50 | 46% | 46% | 46% |
| Heuristic | 0.345 [0.261, 0.463] | -0.095 [-0.160, -0.025] | -0.154 [-0.241, -0.088] | 83% [70%, 95%] | 11% [5%, 17%] | 33% | 0.48 | 93% | 47/50 | 30% | 30% | 30% |
| Rule history | 0.507 [0.410, 0.649] | +0.067 [-0.009, +0.166] | +0.008 [-0.064, +0.071] | 99% [97%, 100%] | 21% [16%, 27%] | 45% | 0.62 | 67% | 50/50 | 52% | 37% | 58% |
| Severity, then rule history | 0.499 [0.392, 0.644] | +0.059 [+0.021, +0.127] | +0.000 [+0.000, +0.000] | 99% [97%, 100%] | 21% [16%, 27%] | 45% | 0.62 | 67% | 50/50 | 52% | 37% | 57% |
| Severity, then model | 0.511 [0.408, 0.642] | +0.072 [+0.021, +0.145] | +0.012 [-0.039, +0.065] | 99% [97%, 100%] | 17% [11%, 24%] | 43% | 0.60 | 73% | 50/50 | 50% | 72% | 46% |

## Without the low-severity rules

203 alerts, 85 true positives.

| Ranking | PR-AUC | Gain over severity | Gain over lookup table | Recall | Volume reduction | Precision | F1 | FP rate | Attack groups kept | Precision at 10 | Precision at 25 | Precision at 50 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| No ranking | 0.419 [0.285, 0.574] | +0.003 [-0.071, +0.041] | -0.019 [-0.152, +0.054] | 100% [100%, 100%] | 0% [0%, 0%] | 42% | 0.59 | 100% | 45/45 | 42% | 42% | 42% |
| Severity | 0.416 [0.281, 0.578] | +0.000 [+0.000, +0.000] | -0.022 [-0.113, +0.020] | 100% [100%, 100%] | 0% [0%, 0%] | 42% | 0.59 | 100% | 45/45 | 41% | 41% | 41% |
| Heuristic | 0.343 [0.213, 0.548] | -0.072 [-0.135, +0.026] | -0.095 [-0.193, -0.007] | 100% [100%, 100%] | 0% [0%, 0%] | 42% | 0.59 | 100% | 45/45 | 20% | 15% | 16% |
| Rule history | 0.433 [0.282, 0.650] | +0.017 [-0.064, +0.159] | -0.005 [-0.088, +0.077] | 92% [82%, 99%] | 10% [5%, 17%] | 43% | 0.58 | 88% | 43/45 | 50% | 32% | 44% |
| Severity, then rule history | 0.438 [0.291, 0.637] | +0.022 [-0.020, +0.113] | +0.000 [+0.000, +0.000] | 96% [88%, 100%] | 6% [3%, 11%] | 43% | 0.60 | 92% | 45/45 | 50% | 32% | 42% |
| Severity, then model | 0.457 [0.311, 0.645] | +0.042 [-0.020, +0.143] | +0.019 [-0.050, +0.089] | 100% [100%, 100%] | 1% [0%, 3%] | 42% | 0.59 | 98% | 45/45 | 50% | 60% | 42% |

## Log-cleared alerts counted as false positives

625 alerts, 121 true positives.

| Ranking | PR-AUC | Gain over severity | Gain over lookup table | Recall | Volume reduction | Precision | F1 | FP rate | Attack groups kept | Precision at 10 | Precision at 25 | Precision at 50 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| No ranking | 0.194 [0.095, 0.382] | -0.101 [-0.170, -0.010] | -0.151 [-0.237, -0.033] | 100% [100%, 100%] | 0% [0%, 0%] | 19% | 0.32 | 100% | 50/50 | 19% | 19% | 19% |
| Severity | 0.295 [0.190, 0.437] | +0.000 [+0.000, +0.000] | -0.050 [-0.107, -0.005] | 100% [100%, 100%] | 0% [0%, 0%] | 19% | 0.32 | 100% | 50/50 | 30% | 30% | 30% |
| Heuristic | 0.194 [0.101, 0.384] | -0.101 [-0.147, -0.017] | -0.151 [-0.216, -0.044] | 83% [71%, 95%] | 8% [4%, 14%] | 17% | 0.29 | 95% | 47/50 | 20% | 13% | 16% |
| Rule history | 0.339 [0.250, 0.473] | +0.044 [-0.014, +0.113] | -0.006 [-0.045, +0.030] | 99% [97%, 100%] | 41% [17%, 57%] | 33% | 0.49 | 49% | 50/50 | 50% | 20% | 14% |
| Severity, then rule history | 0.345 [0.256, 0.481] | +0.050 [+0.005, +0.107] | +0.000 [+0.000, +0.000] | 99% [97%, 100%] | 41% [17%, 57%] | 33% | 0.49 | 49% | 50/50 | 50% | 20% | 14% |
| Severity, then model | 0.355 [0.260, 0.485] | +0.060 [+0.002, +0.114] | +0.011 [-0.039, +0.055] | 99% [97%, 100%] | 38% [13%, 54%] | 31% | 0.47 | 53% | 50/50 | 50% | 32% | 38% |

## Other thresholds

Main view. Recall and volume reduction when the threshold keeps the given share of the true positives on the development split.

| Ranking | 80% on dev | 90% on dev | 95% on dev |
|---|---|---|---|
| No ranking | 100% recall, 0% reduction | 100% recall, 0% reduction | 100% recall, 0% reduction |
| Severity | 100% recall, 0% reduction | 100% recall, 0% reduction | 100% recall, 0% reduction |
| Heuristic | 64% recall, 16% reduction | 79% recall, 10% reduction | 83% recall, 8% reduction |
| Rule history | 93% recall, 55% reduction | 99% recall, 43% reduction | 99% recall, 43% reduction |
| Severity, then rule history | 72% recall, 63% reduction | 98% recall, 52% reduction | 99% recall, 43% reduction |
| Severity, then model | 70% recall, 65% reduction | 98% recall, 48% reduction | 99% recall, 40% reduction |

## Confusion matrices

Main view. Kept alerts are the ones shown.

| Ranking | Attack, kept | Attack, hidden | False positive, kept | False positive, hidden |
|---|---|---|---|---|
| No ranking | 121 | 0 | 473 | 0 |
| Severity | 121 | 0 | 473 | 0 |
| Heuristic | 101 | 20 | 446 | 27 |
| Rule history | 120 | 1 | 216 | 257 |
| Severity, then rule history | 120 | 1 | 216 | 257 |
| Severity, then model | 120 | 1 | 238 | 235 |

## Calibration of the model

Brier score 0.127. Giving every alert the share of true positives would score 0.162. Less is better.

| Probability | Alerts | Mean probability | Actual true positives |
|---|---|---|---|
| 0% to 20% | 332 | 9% | 3% |
| 20% to 40% | 160 | 32% | 41% |
| 40% to 60% | 76 | 50% | 37% |
| 60% to 80% | 26 | 65% | 65% |
| 80% to 100% | 0 | n/a | n/a |

## By rule technique

Main view. True positives kept, out of all.

| Rule technique | Alerts | True positives | Severity: true positives | Severity: alerts | Heuristic: true positives | Heuristic: alerts | Rule history: true positives | Rule history: alerts | Severity, then rule history: true positives | Severity, then rule history: alerts | Severity, then model: true positives | Severity, then model: alerts |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| T1003.001 | 17 | 3 | 3/3 | 17/17 | 3/3 | 17/17 | 3/3 | 17/17 | 3/3 | 17/17 | 3/3 | 17/17 |
| T1021.002 | 8 | 5 | 5/5 | 8/8 | 5/5 | 8/8 | 5/5 | 8/8 | 5/5 | 8/8 | 5/5 | 8/8 |
| T1047 | 19 | 4 | 4/4 | 19/19 | 4/4 | 16/19 | 4/4 | 19/19 | 4/4 | 19/19 | 4/4 | 19/19 |
| T1053.005 | 29 | 23 | 23/23 | 29/29 | 9/23 | 13/29 | 23/23 | 29/29 | 23/23 | 29/29 | 23/23 | 29/29 |
| T1055 | 38 | 18 | 18/18 | 38/38 | 16/18 | 36/38 | 18/18 | 38/38 | 18/18 | 38/38 | 18/18 | 38/38 |
| T1059 | 15 | 0 | 0/0 | 15/15 | 0/0 | 15/15 | 0/0 | 15/15 | 0/0 | 15/15 | 0/0 | 15/15 |
| T1059.001 | 63 | 13 | 13/13 | 63/63 | 11/13 | 57/63 | 13/13 | 63/63 | 13/13 | 63/63 | 13/13 | 63/63 |
| T1070.001 | 1 | 0 | 0/0 | 1/1 | 0/0 | 1/1 | 0/0 | 1/1 | 0/0 | 1/1 | 0/0 | 1/1 |
| T1098 | 4 | 1 | 1/1 | 4/4 | 1/1 | 4/4 | 1/1 | 4/4 | 1/1 | 4/4 | 1/1 | 4/4 |
| T1105 | 90 | 6 | 6/6 | 90/90 | 6/6 | 90/90 | 5/6 | 6/90 | 5/6 | 6/90 | 5/6 | 8/90 |
| T1110 | 6 | 6 | 6/6 | 6/6 | 6/6 | 6/6 | 6/6 | 6/6 | 6/6 | 6/6 | 6/6 | 6/6 |
| T1136.001 | 4 | 2 | 2/2 | 4/4 | 0/2 | 0/4 | 2/2 | 4/4 | 2/2 | 4/4 | 2/2 | 4/4 |
| T1204.002 | 155 | 0 | 0/0 | 155/155 | 0/0 | 155/155 | 0/0 | 2/155 | 0/0 | 2/155 | 0/0 | 11/155 |
| T1218.005 | 8 | 5 | 5/5 | 8/8 | 5/5 | 8/8 | 5/5 | 8/8 | 5/5 | 8/8 | 5/5 | 8/8 |
| T1218.010 | 1 | 1 | 1/1 | 1/1 | 1/1 | 1/1 | 1/1 | 1/1 | 1/1 | 1/1 | 1/1 | 1/1 |
| T1218.011 | 15 | 11 | 11/11 | 15/15 | 11/11 | 15/15 | 11/11 | 15/15 | 11/11 | 15/15 | 11/11 | 15/15 |
| T1490 | 10 | 10 | 10/10 | 10/10 | 10/10 | 10/10 | 10/10 | 10/10 | 10/10 | 10/10 | 10/10 | 10/10 |
| T1543.003 | 21 | 0 | 0/0 | 21/21 | 0/0 | 5/21 | 0/0 | 0/21 | 0/0 | 0/21 | 0/0 | 21/21 |
| T1546.015 | 5 | 0 | 0/0 | 5/5 | 0/0 | 5/5 | 0/0 | 5/5 | 0/0 | 5/5 | 0/0 | 5/5 |
| T1547.001 | 21 | 4 | 4/4 | 21/21 | 4/4 | 21/21 | 4/4 | 21/21 | 4/4 | 21/21 | 4/4 | 21/21 |
| T1562.001 | 8 | 4 | 4/4 | 8/8 | 4/4 | 8/8 | 4/4 | 8/8 | 4/4 | 8/8 | 4/4 | 8/8 |
| T1569.002 | 8 | 4 | 4/4 | 8/8 | 4/4 | 8/8 | 4/4 | 8/8 | 4/4 | 8/8 | 4/4 | 8/8 |
| T1574.001 | 48 | 1 | 1/1 | 48/48 | 1/1 | 48/48 | 1/1 | 48/48 | 1/1 | 48/48 | 1/1 | 38/48 |

## By data source

Main view. True positives kept, out of all.

| Data source | Alerts | True positives | Severity: true positives | Severity: alerts | Heuristic: true positives | Heuristic: alerts | Rule history: true positives | Rule history: alerts | Severity, then rule history: true positives | Severity, then rule history: alerts | Severity, then model: true positives | Severity, then model: alerts |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| evtx_attack_samples | 97 | 37 | 37/37 | 97/97 | 35/37 | 91/97 | 37/37 | 79/97 | 37/37 | 79/97 | 37/37 | 81/97 |
| evtx_baseline | 256 | 0 | 0/0 | 256/256 | 0/0 | 245/256 | 0/0 | 70/256 | 0/0 | 70/256 | 0/0 | 79/256 |
| otrf | 124 | 12 | 12/12 | 124/124 | 12/12 | 120/124 | 12/12 | 88/124 | 12/12 | 88/124 | 12/12 | 94/124 |
| splunk_attack_data | 117 | 72 | 72/72 | 117/117 | 54/72 | 91/117 | 71/72 | 99/117 | 71/72 | 99/117 | 71/72 | 104/117 |
