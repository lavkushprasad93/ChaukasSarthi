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

| Ranking | PR-AUC | Gain over severity | Gain over rule history | Recall | Volume reduction | Precision | F1 | FP rate | Attack groups kept | Precision at 10 | Precision at 25 | Precision at 50 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| No ranking | 0.199 [0.090, 0.405] | -0.147 [-0.235, -0.048] | -0.225 [-0.313, -0.128] | 100% [100%, 100%] | 0% [0%, 0%] | 20% | 0.33 | 100% | 50/50 | 20% | 20% | 20% |
| Severity | 0.346 [0.227, 0.513] | +0.000 [+0.000, +0.000] | -0.079 [-0.175, +0.008] | 100% [100%, 100%] | 0% [0%, 0%] | 20% | 0.33 | 100% | 50/50 | 40% | 40% | 40% |
| Heuristic | 0.208 [0.105, 0.409] | -0.138 [-0.199, -0.045] | -0.217 [-0.282, -0.116] | 84% [71%, 96%] | 8% [5%, 16%] | 18% | 0.30 | 94% | 47/50 | 20% | 16% | 16% |
| Rule history | 0.424 [0.295, 0.603] | +0.079 [-0.008, +0.175] | +0.000 [+0.000, +0.000] | 99% [97%, 100%] | 44% [20%, 58%] | 35% | 0.52 | 45% | 50/50 | 60% | 44% | 36% |
| Model | 0.616 [0.498, 0.737] | +0.271 [+0.108, +0.418] | +0.192 [+0.034, +0.338] | 96% [91%, 100%] | 55% [27%, 72%] | 42% | 0.59 | 32% | 49/50 | 70% | 72% | 76% |

## False positives from benign logs only

378 alerts, 122 true positives.

| Ranking | PR-AUC | Gain over severity | Gain over rule history | Recall | Volume reduction | Precision | F1 | FP rate | Attack groups kept | Precision at 10 | Precision at 25 | Precision at 50 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| No ranking | 0.323 [0.133, 1.000] | -0.320 [-0.395, +0.000] | -0.388 [-0.434, +0.000] | 100% [100%, 100%] | 0% [0%, 0%] | 32% | 0.49 | 100% | 50/50 | 32% | 32% | 32% |
| Severity | 0.643 [0.381, 1.000] | +0.000 [+0.000, +0.000] | -0.067 [-0.138, +0.013] | 100% [100%, 100%] | 0% [0%, 0%] | 32% | 0.49 | 100% | 50/50 | 80% | 80% | 79% |
| Heuristic | 0.366 [0.158, 1.000] | -0.277 [-0.322, +0.000] | -0.344 [-0.394, +0.000] | 84% [69%, 95%] | 8% [4%, 26%] | 29% | 0.43 | 96% | 47/50 | 30% | 32% | 48% |
| Rule history | 0.710 [0.446, 1.000] | +0.067 [-0.013, +0.138] | +0.000 [+0.000, +0.000] | 99% [97%, 100%] | 49% [0%, 63%] | 63% | 0.77 | 27% | 50/50 | 81% | 59% | 63% |
| Model | 0.963 [0.903, 1.000] | +0.320 [-0.000, +0.563] | +0.253 [-0.000, +0.489] | 96% [91%, 100%] | 60% [2%, 77%] | 77% | 0.86 | 13% | 49/50 | 100% | 100% | 100% |

## False positives from attack logs only

357 alerts, 122 true positives.

| Ranking | PR-AUC | Gain over severity | Gain over rule history | Recall | Volume reduction | Precision | F1 | FP rate | Attack groups kept | Precision at 10 | Precision at 25 | Precision at 50 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| No ranking | 0.342 [0.242, 0.444] | -0.084 [-0.166, -0.025] | -0.170 [-0.287, -0.102] | 100% [100%, 100%] | 0% [0%, 0%] | 34% | 0.51 | 100% | 50/50 | 34% | 34% | 34% |
| Severity | 0.426 [0.319, 0.554] | +0.000 [+0.000, +0.000] | -0.085 [-0.185, -0.004] | 100% [100%, 100%] | 0% [0%, 0%] | 34% | 0.51 | 100% | 50/50 | 45% | 45% | 45% |
| Heuristic | 0.339 [0.255, 0.459] | -0.087 [-0.149, -0.018] | -0.173 [-0.264, -0.097] | 84% [70%, 95%] | 11% [6%, 17%] | 32% | 0.46 | 92% | 47/50 | 30% | 32% | 29% |
| Rule history | 0.512 [0.414, 0.653] | +0.085 [+0.004, +0.185] | +0.000 [+0.000, +0.000] | 99% [97%, 100%] | 23% [17%, 30%] | 44% | 0.61 | 65% | 50/50 | 60% | 48% | 58% |
| Model | 0.627 [0.514, 0.757] | +0.200 [+0.083, +0.313] | +0.115 [+0.008, +0.209] | 96% [91%, 100%] | 32% [23%, 41%] | 48% | 0.64 | 53% | 49/50 | 70% | 72% | 76% |

## Without the low-severity rules

210 alerts, 86 true positives.

| Ranking | PR-AUC | Gain over severity | Gain over rule history | Recall | Volume reduction | Precision | F1 | FP rate | Attack groups kept | Precision at 10 | Precision at 25 | Precision at 50 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| No ranking | 0.410 [0.280, 0.558] | +0.002 [-0.072, +0.041] | -0.037 [-0.182, +0.034] | 100% [100%, 100%] | 0% [0%, 0%] | 41% | 0.58 | 100% | 45/45 | 41% | 41% | 41% |
| Severity | 0.407 [0.272, 0.565] | +0.000 [+0.000, +0.000] | -0.039 [-0.183, +0.051] | 100% [100%, 100%] | 0% [0%, 0%] | 41% | 0.58 | 100% | 45/45 | 40% | 40% | 40% |
| Heuristic | 0.342 [0.212, 0.542] | -0.065 [-0.126, +0.034] | -0.104 [-0.207, -0.024] | 100% [100%, 100%] | 0% [0%, 0%] | 41% | 0.58 | 100% | 45/45 | 20% | 16% | 16% |
| Rule history | 0.446 [0.288, 0.663] | +0.039 [-0.051, +0.183] | +0.000 [+0.000, +0.000] | 92% [82%, 99%] | 10% [6%, 17%] | 42% | 0.58 | 88% | 43/45 | 60% | 44% | 42% |
| Model | 0.633 [0.518, 0.771] | +0.226 [+0.087, +0.379] | +0.187 [+0.017, +0.340] | 88% [76%, 97%] | 31% [15%, 47%] | 53% | 0.66 | 55% | 43/45 | 70% | 72% | 64% |

## Log-cleared alerts counted as false positives

644 alerts, 122 true positives.

| Ranking | PR-AUC | Gain over severity | Gain over rule history | Recall | Volume reduction | Precision | F1 | FP rate | Attack groups kept | Precision at 10 | Precision at 25 | Precision at 50 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| No ranking | 0.189 [0.094, 0.371] | -0.101 [-0.171, -0.011] | -0.157 [-0.229, -0.056] | 100% [100%, 100%] | 0% [0%, 0%] | 19% | 0.32 | 100% | 50/50 | 19% | 19% | 19% |
| Severity | 0.291 [0.190, 0.429] | +0.000 [+0.000, +0.000] | -0.056 [-0.128, +0.006] | 100% [100%, 100%] | 0% [0%, 0%] | 19% | 0.32 | 100% | 50/50 | 30% | 30% | 30% |
| Heuristic | 0.198 [0.103, 0.391] | -0.093 [-0.141, -0.004] | -0.149 [-0.213, -0.046] | 84% [71%, 95%] | 8% [4%, 14%] | 17% | 0.28 | 94% | 47/50 | 20% | 15% | 16% |
| Rule history | 0.347 [0.253, 0.478] | +0.056 [-0.006, +0.128] | +0.000 [+0.000, +0.000] | 99% [97%, 100%] | 42% [18%, 57%] | 32% | 0.49 | 49% | 50/50 | 60% | 24% | 18% |
| Model | 0.484 [0.380, 0.611] | +0.193 [+0.079, +0.320] | +0.137 [+0.027, +0.256] | 96% [91%, 100%] | 52% [25%, 70%] | 38% | 0.55 | 36% | 49/50 | 50% | 52% | 52% |

## Other thresholds

Main view. Recall and volume reduction when the threshold keeps the given share of the true positives on the development split.

| Ranking | 80% on dev | 90% on dev | 95% on dev |
|---|---|---|---|
| No ranking | 100% recall, 0% reduction | 100% recall, 0% reduction | 100% recall, 0% reduction |
| Severity | 100% recall, 0% reduction | 100% recall, 0% reduction | 100% recall, 0% reduction |
| Heuristic | 65% recall, 18% reduction | 78% recall, 11% reduction | 84% recall, 8% reduction |
| Rule history | 93% recall, 55% reduction | 99% recall, 44% reduction | 99% recall, 44% reduction |
| Model | 84% recall, 69% reduction | 92% recall, 60% reduction | 96% recall, 55% reduction |

## Confusion matrices

Main view. Kept alerts are the ones shown.

| Ranking | Attack, kept | Attack, hidden | False positive, kept | False positive, hidden |
|---|---|---|---|---|
| No ranking | 122 | 0 | 491 | 0 |
| Severity | 122 | 0 | 491 | 0 |
| Heuristic | 102 | 20 | 461 | 30 |
| Rule history | 121 | 1 | 223 | 268 |
| Model | 117 | 5 | 159 | 332 |

## Calibration of the model

Brier score 0.104. Giving every alert the share of true positives would score 0.159. Less is better.

| Model score | Alerts | Mean score | Actual true positives |
|---|---|---|---|
| 0% to 20% | 376 | 7% | 3% |
| 20% to 40% | 113 | 29% | 36% |
| 40% to 60% | 71 | 49% | 44% |
| 60% to 80% | 45 | 69% | 76% |
| 80% to 100% | 8 | 84% | 62% |

## By rule technique

Main view. True positives kept, out of all.

| Rule technique | Alerts | True positives | Severity: true positives | Severity: alerts | Heuristic: true positives | Heuristic: alerts | Rule history: true positives | Rule history: alerts | Model: true positives | Model: alerts |
|---|---|---|---|---|---|---|---|---|---|---|
| T1003.001 | 17 | 3 | 3/3 | 17/17 | 3/3 | 17/17 | 3/3 | 17/17 | 3/3 | 16/17 |
| T1021.002 | 8 | 5 | 5/5 | 8/8 | 5/5 | 8/8 | 5/5 | 8/8 | 5/5 | 8/8 |
| T1047 | 19 | 4 | 4/4 | 19/19 | 4/4 | 16/19 | 4/4 | 19/19 | 4/4 | 19/19 |
| T1053.005 | 29 | 23 | 23/23 | 29/29 | 9/23 | 13/29 | 23/23 | 29/29 | 23/23 | 26/29 |
| T1055 | 38 | 18 | 18/18 | 38/38 | 16/18 | 36/38 | 18/18 | 38/38 | 16/18 | 27/38 |
| T1059 | 18 | 0 | 0/0 | 18/18 | 0/0 | 18/18 | 0/0 | 18/18 | 0/0 | 14/18 |
| T1059.001 | 66 | 13 | 13/13 | 66/66 | 11/13 | 60/66 | 13/13 | 66/66 | 13/13 | 59/66 |
| T1070.001 | 1 | 0 | 0/0 | 1/1 | 0/0 | 1/1 | 0/0 | 1/1 | 0/0 | 0/1 |
| T1098 | 4 | 1 | 1/1 | 4/4 | 1/1 | 4/4 | 1/1 | 4/4 | 1/1 | 2/4 |
| T1105 | 91 | 6 | 6/6 | 91/91 | 6/6 | 91/91 | 5/6 | 7/91 | 4/6 | 6/91 |
| T1110 | 6 | 6 | 6/6 | 6/6 | 6/6 | 6/6 | 6/6 | 6/6 | 6/6 | 6/6 |
| T1136.001 | 4 | 2 | 2/2 | 4/4 | 0/2 | 0/4 | 2/2 | 4/4 | 2/2 | 2/4 |
| T1204.002 | 166 | 0 | 0/0 | 166/166 | 0/0 | 166/166 | 0/0 | 2/166 | 0/0 | 2/166 |
| T1218.005 | 9 | 6 | 6/6 | 9/9 | 6/6 | 9/9 | 6/6 | 9/9 | 6/6 | 9/9 |
| T1218.010 | 1 | 1 | 1/1 | 1/1 | 1/1 | 1/1 | 1/1 | 1/1 | 1/1 | 1/1 |
| T1218.011 | 15 | 11 | 11/11 | 15/15 | 11/11 | 15/15 | 11/11 | 15/15 | 10/11 | 14/15 |
| T1490 | 10 | 10 | 10/10 | 10/10 | 10/10 | 10/10 | 10/10 | 10/10 | 10/10 | 10/10 |
| T1543.003 | 21 | 0 | 0/0 | 21/21 | 0/0 | 5/21 | 0/0 | 0/21 | 0/0 | 10/21 |
| T1546.015 | 5 | 0 | 0/0 | 5/5 | 0/0 | 5/5 | 0/0 | 5/5 | 0/0 | 3/5 |
| T1547.001 | 21 | 4 | 4/4 | 21/21 | 4/4 | 21/21 | 4/4 | 21/21 | 4/4 | 21/21 |
| T1562.001 | 8 | 4 | 4/4 | 8/8 | 4/4 | 5/8 | 4/4 | 8/8 | 4/4 | 6/8 |
| T1569.002 | 8 | 4 | 4/4 | 8/8 | 4/4 | 8/8 | 4/4 | 8/8 | 4/4 | 8/8 |
| T1574.001 | 48 | 1 | 1/1 | 48/48 | 1/1 | 48/48 | 1/1 | 48/48 | 1/1 | 7/48 |

## By data source

Main view. True positives kept, out of all.

| Data source | Alerts | True positives | Severity: true positives | Severity: alerts | Heuristic: true positives | Heuristic: alerts | Rule history: true positives | Rule history: alerts | Model: true positives | Model: alerts |
|---|---|---|---|---|---|---|---|---|---|---|
| evtx_attack_samples | 97 | 37 | 37/37 | 97/97 | 35/37 | 91/97 | 37/37 | 79/97 | 35/37 | 71/97 |
| evtx_baseline | 256 | 0 | 0/0 | 256/256 | 0/0 | 245/256 | 0/0 | 70/256 | 0/0 | 34/256 |
| otrf | 143 | 13 | 13/13 | 143/143 | 13/13 | 136/143 | 13/13 | 96/143 | 12/13 | 75/143 |
| splunk_attack_data | 117 | 72 | 72/72 | 117/117 | 54/72 | 91/117 | 71/72 | 99/117 | 70/72 | 96/117 |
