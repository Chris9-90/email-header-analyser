# Evaluation run 1: baseline (1,000 real phishing emails, Phishing Pot)

- Date: 2026-12-03 16:17
- Emails tested: **997** (997 phishing, 0 legitimate)
- Mode: offline (headers + body only)
- Decision rule: score >= **50** is classed as phishing
- Average analysis time: 19 ms per email

## Confusion matrix

| | Predicted phishing | Predicted legitimate |
|---|---|---|
| **Actually phishing** | 152 (TP) | 845 (FN) |
| **Actually legitimate** | 0 (FP) | 0 (TN) |

## Metrics

| Metric | Value | Meaning |
|---|---|---|
| Accuracy | 15.2% | Share of all emails classified correctly |
| Precision | 100.0% | Of emails flagged as phishing, how many really were |
| Recall (detection rate) | 15.2% | Of real phishing emails, how many were caught |
| F1 score | 26.5% | Balance of precision and recall |
| False positive rate | 0.0% | Genuine emails wrongly flagged |

## Effect of the threshold

| Threshold | Accuracy | Precision | Recall | F1 | False positive rate |
|---|---|---|---|---|---|
| 20 | 69.9% | 100.0% | 69.9% | 82.3% | 0.0% |
| 30 | 52.3% | 100.0% | 52.3% | 68.6% | 0.0% |
| 40 | 25.8% | 100.0% | 25.8% | 41.0% | 0.0% |
| 50 | 15.2% | 100.0% | 15.2% | 26.5% | 0.0% |
| 60 | 6.2% | 100.0% | 6.2% | 11.7% | 0.0% |
| 70 | 2.3% | 100.0% | 2.3% | 4.5% | 0.0% |

## Score distribution

| Group | Average score | Lowest | Highest |
|---|---|---|---|
| Phishing | 29.1 | 0 | 100 |
| Legitimate | 0.0 | 0 | 0 |

## Misclassified emails

| File | Actual | Score | Main findings |
|---|---|---|---|
| phishing/sample-1.eml | phishing | 25 | No DKIM signature; Return-Path differs from From |
| phishing/sample-10003.eml | phishing | 25 | Return-Path differs from From; Pressure / urgency language |
| phishing/sample-10020.eml | phishing | 15 | - |
| phishing/sample-10025.eml | phishing | 5 | - |
| phishing/sample-10031.eml | phishing | 0 | - |
| phishing/sample-10041.eml | phishing | 0 | - |
| phishing/sample-10047.eml | phishing | 40 | Deceptive link in the body; No DKIM signature |
| phishing/sample-10049.eml | phishing | 35 | Reply-To differs from From |
| phishing/sample-10052.eml | phishing | 15 | No DKIM signature |
| phishing/sample-10054.eml | phishing | 5 | - |
| phishing/sample-10060.eml | phishing | 0 | - |
| phishing/sample-10072.eml | phishing | 20 | Reply-To differs from From |
| phishing/sample-10074.eml | phishing | 0 | - |
| phishing/sample-10087.eml | phishing | 30 | Reply-To differs from From |
| phishing/sample-10104.eml | phishing | 15 | No DKIM signature |
| phishing/sample-10111.eml | phishing | 5 | - |
| phishing/sample-10115.eml | phishing | 40 | Deceptive link in the body; No DKIM signature |
| phishing/sample-10117.eml | phishing | 10 | - |
| phishing/sample-10122.eml | phishing | 20 | No DKIM signature |
| phishing/sample-10124.eml | phishing | 40 | Reply-To differs from From; No DKIM signature |
| phishing/sample-10126.eml | phishing | 40 | Reply-To differs from From; No DKIM signature |
| phishing/sample-10129.eml | phishing | 25 | No DKIM signature; Missing From address |
| phishing/sample-1013.eml | phishing | 40 | Deceptive links in the body; No DKIM signature |
| phishing/sample-10145.eml | phishing | 5 | - |
| phishing/sample-10148.eml | phishing | 35 | SPF failed |
| phishing/sample-10151.eml | phishing | 15 | No DKIM signature |
| phishing/sample-10153.eml | phishing | 20 | No DKIM signature |
| phishing/sample-10167.eml | phishing | 35 | SPF failed |
| phishing/sample-10179.eml | phishing | 20 | No DKIM signature |
| phishing/sample-10180.eml | phishing | 40 | Reply-To differs from From; No DKIM signature |
| phishing/sample-10185.eml | phishing | 0 | - |
| phishing/sample-1019.eml | phishing | 40 | Deceptive links in the body; No DKIM signature |
| phishing/sample-10193.eml | phishing | 35 | SPF failed |
| phishing/sample-10211.eml | phishing | 35 | SPF failed |
| phishing/sample-10216.eml | phishing | 40 | Reply-To differs from From; No DKIM signature |
| phishing/sample-10220.eml | phishing | 40 | Reply-To differs from From; No DKIM signature |
| phishing/sample-10223.eml | phishing | 35 | SPF failed |
| phishing/sample-10225.eml | phishing | 35 | SPF failed |
| phishing/sample-10229.eml | phishing | 40 | Reply-To differs from From; No DKIM signature |
| phishing/sample-10236.eml | phishing | 35 | SPF failed |
| phishing/sample-10238.eml | phishing | 40 | Reply-To differs from From; No DKIM signature |
| phishing/sample-10241.eml | phishing | 0 | - |
| phishing/sample-10243.eml | phishing | 30 | Display name impersonation |
| phishing/sample-10254.eml | phishing | 20 | No DKIM signature |
| phishing/sample-10267.eml | phishing | 35 | SPF failed |
| phishing/sample-10269.eml | phishing | 35 | SPF failed |
| phishing/sample-1027.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-10299.eml | phishing | 15 | No DKIM signature |
| phishing/sample-103.eml | phishing | 0 | - |
| phishing/sample-10300.eml | phishing | 20 | No DKIM signature |
| phishing/sample-10313.eml | phishing | 35 | SPF failed |
| phishing/sample-10317.eml | phishing | 40 | Reply-To differs from From; No DKIM signature |
| phishing/sample-10319.eml | phishing | 40 | Reply-To differs from From; No DKIM signature |
| phishing/sample-10326.eml | phishing | 35 | SPF failed |
| phishing/sample-10328.eml | phishing | 35 | SPF failed |
| phishing/sample-10330.eml | phishing | 35 | SPF failed |
| phishing/sample-10332.eml | phishing | 35 | SPF failed |
| phishing/sample-10337.eml | phishing | 35 | SPF failed |
| phishing/sample-10349.eml | phishing | 30 | Reply-To differs from From |
| phishing/sample-10353.eml | phishing | 40 | Reply-To differs from From; No DKIM signature |
| phishing/sample-10356.eml | phishing | 30 | DKIM failed |
| phishing/sample-10366.eml | phishing | 35 | SPF failed |
| phishing/sample-10375.eml | phishing | 35 | SPF failed |
| phishing/sample-10377.eml | phishing | 35 | SPF failed |
| phishing/sample-10385.eml | phishing | 10 | No DKIM signature |
| phishing/sample-10391.eml | phishing | 35 | SPF failed |
| phishing/sample-10401.eml | phishing | 35 | Reply-To differs from From; Return-Path differs from From |
| phishing/sample-10408.eml | phishing | 25 | No DKIM signature; Return-Path differs from From |
| phishing/sample-1041.eml | phishing | 40 | Deceptive links in the body; No DKIM signature |
| phishing/sample-10413.eml | phishing | 35 | SPF failed |
| phishing/sample-10425.eml | phishing | 35 | SPF failed |
| phishing/sample-10429.eml | phishing | 20 | Return-Path differs from From |
| phishing/sample-10431.eml | phishing | 35 | SPF failed |
| phishing/sample-10437.eml | phishing | 35 | SPF failed |
| phishing/sample-10450.eml | phishing | 35 | SPF failed |
| phishing/sample-10452.eml | phishing | 35 | SPF failed |
| phishing/sample-10478.eml | phishing | 20 | Reply-To differs from From |
| phishing/sample-10490.eml | phishing | 20 | No DKIM signature |
| phishing/sample-10500.eml | phishing | 15 | Return-Path differs from From |
| phishing/sample-10504.eml | phishing | 35 | SPF failed |
| phishing/sample-10506.eml | phishing | 0 | - |
| phishing/sample-10509.eml | phishing | 35 | SPF failed |
| phishing/sample-10515.eml | phishing | 20 | No DKIM signature |
| phishing/sample-10531.eml | phishing | 40 | Reply-To differs from From; No DKIM signature |
| phishing/sample-10533.eml | phishing | 40 | Reply-To differs from From; No DKIM signature |
| phishing/sample-10538.eml | phishing | 20 | No DKIM signature |
| phishing/sample-10542.eml | phishing | 30 | Reply-To differs from From |
| phishing/sample-10544.eml | phishing | 20 | No DKIM signature |
| phishing/sample-10546.eml | phishing | 20 | No DKIM signature |
| phishing/sample-10553.eml | phishing | 30 | Reply-To differs from From |
| phishing/sample-10555.eml | phishing | 0 | - |
| phishing/sample-10559.eml | phishing | 40 | DKIM failed; Missing From address; Suspicious links in the body |
| phishing/sample-10564.eml | phishing | 40 | Reply-To differs from From; No DKIM signature |
| phishing/sample-10566.eml | phishing | 40 | Reply-To differs from From; No DKIM signature |
| phishing/sample-10568.eml | phishing | 40 | Reply-To differs from From; No DKIM signature |
| phishing/sample-10571.eml | phishing | 25 | No DKIM signature; Return-Path differs from From |
| phishing/sample-10577.eml | phishing | 20 | No DKIM signature |
| phishing/sample-10579.eml | phishing | 30 | Reply-To differs from From |
| phishing/sample-10580.eml | phishing | 40 | Reply-To differs from From; No DKIM signature |
| phishing/sample-10589.eml | phishing | 5 | - |
| phishing/sample-10590.eml | phishing | 10 | - |
| phishing/sample-10591.eml | phishing | 35 | Reply-To differs from From |
| phishing/sample-10595.eml | phishing | 15 | No DKIM signature |
| phishing/sample-10596.eml | phishing | 10 | Pressure / urgency language |
| phishing/sample-10600.eml | phishing | 10 | - |
| phishing/sample-10609.eml | phishing | 40 | Deceptive link in the body; No DKIM signature |
| phishing/sample-10616.eml | phishing | 10 | - |
| phishing/sample-10618.eml | phishing | 10 | No DKIM signature |
| phishing/sample-1062.eml | phishing | 20 | Reply-To differs from From |
| phishing/sample-10622.eml | phishing | 30 | Reply-To differs from From |
| phishing/sample-10628.eml | phishing | 40 | Reply-To differs from From; No DKIM signature |
| phishing/sample-10632.eml | phishing | 5 | - |
| phishing/sample-10634.eml | phishing | 5 | - |
| phishing/sample-1064.eml | phishing | 20 | Return-Path differs from From |
| phishing/sample-10645.eml | phishing | 35 | Reply-To differs from From |
| phishing/sample-1065.eml | phishing | 30 | Reply-To differs from From; Return-Path differs from From |
| phishing/sample-10654.eml | phishing | 30 | Reply-To differs from From |
| phishing/sample-10672.eml | phishing | 35 | SPF failed |
| phishing/sample-10679.eml | phishing | 20 | No DKIM signature |
| phishing/sample-1068.eml | phishing | 40 | Reply-To differs from From; No DKIM signature |
| phishing/sample-10681.eml | phishing | 30 | Reply-To differs from From |
| phishing/sample-10683.eml | phishing | 0 | - |
| phishing/sample-10685.eml | phishing | 35 | SPF failed |
| phishing/sample-10686.eml | phishing | 35 | SPF failed |
| phishing/sample-10694.eml | phishing | 35 | SPF failed |
| phishing/sample-10704.eml | phishing | 35 | SPF failed; Missing From address |
| phishing/sample-10706.eml | phishing | 15 | No DKIM signature |
| phishing/sample-10708.eml | phishing | 35 | SPF failed |
| phishing/sample-10710.eml | phishing | 35 | SPF failed |
| phishing/sample-10712.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-10715.eml | phishing | 40 | Reply-To differs from From; No DKIM signature |
| phishing/sample-10719.eml | phishing | 40 | Reply-To differs from From; No DKIM signature |
| phishing/sample-10720.eml | phishing | 40 | Reply-To differs from From; No DKIM signature |
| phishing/sample-10722.eml | phishing | 40 | Reply-To differs from From; No DKIM signature |
| phishing/sample-10723.eml | phishing | 35 | SPF failed |
| phishing/sample-10725.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-10728.eml | phishing | 20 | No DKIM signature |
| phishing/sample-1073.eml | phishing | 30 | No DKIM signature; Return-Path differs from From |
| phishing/sample-10735.eml | phishing | 30 | DKIM failed |
| phishing/sample-10746.eml | phishing | 35 | SPF failed |
| phishing/sample-10748.eml | phishing | 35 | SPF failed |
| phishing/sample-10750.eml | phishing | 15 | Return-Path differs from From |
| phishing/sample-10755.eml | phishing | 35 | SPF failed; Missing From address |
| phishing/sample-10757.eml | phishing | 40 | Deceptive link in the body; No DKIM signature |
| phishing/sample-10763.eml | phishing | 5 | - |
| phishing/sample-10767.eml | phishing | 35 | SPF failed |
| phishing/sample-10773.eml | phishing | 5 | - |
| phishing/sample-10778.eml | phishing | 20 | Reply-To differs from From |
| phishing/sample-10779.eml | phishing | 35 | SPF failed |
| phishing/sample-10780.eml | phishing | 35 | SPF failed |
| phishing/sample-10782.eml | phishing | 35 | SPF failed |
| phishing/sample-10789.eml | phishing | 5 | - |
| phishing/sample-10790.eml | phishing | 30 | Reply-To differs from From |
| phishing/sample-10797.eml | phishing | 35 | SPF failed |
| phishing/sample-10799.eml | phishing | 35 | SPF failed |
| phishing/sample-10803.eml | phishing | 30 | DKIM failed |
| phishing/sample-10811.eml | phishing | 40 | SPF soft-fail; No DKIM signature; Return-Path differs from From |
| phishing/sample-10821.eml | phishing | 35 | SPF failed |
| phishing/sample-10823.eml | phishing | 30 | Deceptive links in the body |
| phishing/sample-10830.eml | phishing | 35 | SPF failed |
| phishing/sample-10836.eml | phishing | 20 | No DKIM signature |
| phishing/sample-10839.eml | phishing | 40 | Deceptive link in the body; No DKIM signature |
| phishing/sample-10842.eml | phishing | 40 | Deceptive link in the body; No DKIM signature |
| phishing/sample-10843.eml | phishing | 30 | Reply-To differs from From |
| phishing/sample-10847.eml | phishing | 35 | SPF failed |
| phishing/sample-10848.eml | phishing | 15 | Return-Path differs from From |
| phishing/sample-10854.eml | phishing | 20 | Reply-To differs from From |
| phishing/sample-10856.eml | phishing | 35 | SPF failed |
| phishing/sample-1086.eml | phishing | 20 | Reply-To differs from From |
| phishing/sample-10870.eml | phishing | 35 | SPF failed |
| phishing/sample-10872.eml | phishing | 20 | Reply-To differs from From |
| phishing/sample-10873.eml | phishing | 15 | No DKIM signature |
| phishing/sample-1088.eml | phishing | 5 | - |
| phishing/sample-10881.eml | phishing | 35 | SPF failed |
| phishing/sample-10891.eml | phishing | 35 | SPF failed |
| phishing/sample-10894.eml | phishing | 30 | No DKIM signature; Return-Path differs from From |
| phishing/sample-10896.eml | phishing | 30 | Reply-To differs from From |
| phishing/sample-109.eml | phishing | 15 | Missing From address |
| phishing/sample-10942.eml | phishing | 20 | No DKIM signature |
| phishing/sample-10957.eml | phishing | 30 | Reply-To differs from From |
| phishing/sample-10966.eml | phishing | 30 | Reply-To differs from From |
| phishing/sample-1097.eml | phishing | 35 | SPF failed |
| phishing/sample-10982.eml | phishing | 35 | SPF failed |
| phishing/sample-11004.eml | phishing | 40 | Deceptive link in the body; No DKIM signature |
| phishing/sample-11010.eml | phishing | 35 | SPF failed |
| phishing/sample-11024.eml | phishing | 35 | SPF failed |
| phishing/sample-11036.eml | phishing | 35 | SPF failed |
| phishing/sample-11067.eml | phishing | 0 | - |
| phishing/sample-11073.eml | phishing | 45 | Reply-To differs from From; No DKIM signature; Return-Path differs from From |
| phishing/sample-1108.eml | phishing | 35 | SPF failed |
| phishing/sample-11087.eml | phishing | 35 | SPF failed |
| phishing/sample-11143.eml | phishing | 35 | SPF failed |
| phishing/sample-11211.eml | phishing | 35 | SPF failed |
| phishing/sample-11213.eml | phishing | 45 | DMARC failed; No DKIM signature |
| phishing/sample-11228.eml | phishing | 35 | SPF failed |
| phishing/sample-11243.eml | phishing | 35 | SPF failed |
| phishing/sample-11247.eml | phishing | 35 | SPF failed |
| phishing/sample-1126.eml | phishing | 15 | No DKIM signature |
| phishing/sample-11260.eml | phishing | 35 | SPF failed |
| phishing/sample-11269.eml | phishing | 5 | - |
| phishing/sample-11270.eml | phishing | 35 | SPF failed |
| phishing/sample-11276.eml | phishing | 5 | - |
| phishing/sample-11285.eml | phishing | 15 | No DKIM signature |
| phishing/sample-11288.eml | phishing | 35 | SPF failed |
| phishing/sample-11293.eml | phishing | 20 | No DKIM signature |
| phishing/sample-11317.eml | phishing | 45 | Deceptive link in the body; No DKIM signature |
| phishing/sample-1136.eml | phishing | 40 | Reply-To differs from From; No DKIM signature |
| phishing/sample-11366.eml | phishing | 35 | SPF failed; Missing From address |
| phishing/sample-11368.eml | phishing | 35 | SPF failed |
| phishing/sample-11376.eml | phishing | 35 | SPF failed |
| phishing/sample-11389.eml | phishing | 35 | SPF failed |
| phishing/sample-11393.eml | phishing | 30 | Deceptive link in the body |
| phishing/sample-11403.eml | phishing | 35 | SPF failed |
| phishing/sample-11404.eml | phishing | 30 | DKIM failed |
| phishing/sample-11405.eml | phishing | 35 | SPF failed |
| phishing/sample-11406.eml | phishing | 35 | SPF failed |
| phishing/sample-11410.eml | phishing | 15 | No DKIM signature |
| phishing/sample-11414.eml | phishing | 35 | SPF failed |
| phishing/sample-11431.eml | phishing | 35 | SPF failed |
| phishing/sample-11453.eml | phishing | 5 | - |
| phishing/sample-11461.eml | phishing | 30 | DKIM failed |
| phishing/sample-11465.eml | phishing | 35 | SPF failed |
| phishing/sample-1148.eml | phishing | 15 | No DKIM signature |
| phishing/sample-11482.eml | phishing | 20 | Reply-To differs from From |
| phishing/sample-11487.eml | phishing | 40 | SPF soft-fail; No DKIM signature; Return-Path differs from From |
| phishing/sample-11489.eml | phishing | 40 | Deceptive links in the body; No DKIM signature |
| phishing/sample-11513.eml | phishing | 5 | - |
| phishing/sample-11514.eml | phishing | 20 | Reply-To differs from From |
| phishing/sample-11522.eml | phishing | 40 | Reply-To differs from From; No DKIM signature |
| phishing/sample-11530.eml | phishing | 10 | - |
| phishing/sample-11535.eml | phishing | 20 | No DKIM signature |
| phishing/sample-11539.eml | phishing | 35 | SPF failed |
| phishing/sample-11550.eml | phishing | 10 | - |
| phishing/sample-11551.eml | phishing | 15 | No DKIM signature |
| phishing/sample-11555.eml | phishing | 0 | - |
| phishing/sample-11562.eml | phishing | 5 | - |
| phishing/sample-11569.eml | phishing | 35 | SPF failed |
| phishing/sample-11570.eml | phishing | 35 | SPF failed |
| phishing/sample-11573.eml | phishing | 15 | No DKIM signature |
| phishing/sample-11575.eml | phishing | 35 | SPF failed |
| phishing/sample-11588.eml | phishing | 35 | SPF failed |
| phishing/sample-11590.eml | phishing | 25 | No DKIM signature; Return-Path differs from From |
| phishing/sample-11614.eml | phishing | 35 | SPF failed |
| phishing/sample-11618.eml | phishing | 15 | No DKIM signature |
| phishing/sample-1162.eml | phishing | 20 | No DKIM signature |
| phishing/sample-11621.eml | phishing | 35 | SPF failed |
| phishing/sample-11627.eml | phishing | 20 | No DKIM signature |
| phishing/sample-11637.eml | phishing | 40 | Reply-To differs from From; No DKIM signature |
| phishing/sample-11644.eml | phishing | 40 | Reply-To differs from From; No DKIM signature |
| phishing/sample-11647.eml | phishing | 30 | Reply-To differs from From |
| phishing/sample-11654.eml | phishing | 30 | Reply-To differs from From |
| phishing/sample-11656.eml | phishing | 35 | SPF failed |
| phishing/sample-11670.eml | phishing | 45 | Reply-To differs from From; No DKIM signature; Return-Path differs from From |
| phishing/sample-11692.eml | phishing | 35 | SPF failed |
| phishing/sample-117.eml | phishing | 35 | SPF failed |
| phishing/sample-11701.eml | phishing | 30 | DKIM failed |
| phishing/sample-11713.eml | phishing | 35 | SPF failed |
| phishing/sample-11730.eml | phishing | 35 | SPF failed |
| phishing/sample-11742.eml | phishing | 35 | SPF failed |
| phishing/sample-11764.eml | phishing | 35 | SPF failed |
| phishing/sample-11793.eml | phishing | 35 | SPF failed |
| phishing/sample-11796.eml | phishing | 35 | SPF failed |
| phishing/sample-11805.eml | phishing | 35 | SPF failed |
| phishing/sample-11807.eml | phishing | 0 | - |
| phishing/sample-11824.eml | phishing | 35 | SPF failed |
| phishing/sample-11827.eml | phishing | 5 | - |
| phishing/sample-11846.eml | phishing | 15 | Return-Path differs from From |
| phishing/sample-11852.eml | phishing | 35 | SPF failed |
| phishing/sample-11864.eml | phishing | 5 | - |
| phishing/sample-11898.eml | phishing | 40 | Deceptive link in the body; No DKIM signature |
| phishing/sample-11904.eml | phishing | 35 | SPF failed |
| phishing/sample-11924.eml | phishing | 35 | SPF failed |
| phishing/sample-11931.eml | phishing | 40 | Deceptive link in the body; No DKIM signature |
| phishing/sample-11933.eml | phishing | 35 | SPF failed; Missing From address |
| phishing/sample-11947.eml | phishing | 30 | DKIM failed |
| phishing/sample-11959.eml | phishing | 35 | SPF failed |
| phishing/sample-11972.eml | phishing | 40 | Deceptive link in the body; No DKIM signature |
| phishing/sample-11974.eml | phishing | 35 | SPF failed |
| phishing/sample-1200.eml | phishing | 35 | SPF failed |
| phishing/sample-12013.eml | phishing | 0 | - |
| phishing/sample-12039.eml | phishing | 15 | No DKIM signature |
| phishing/sample-12097.eml | phishing | 40 | Deceptive link in the body; No DKIM signature |
| phishing/sample-12126.eml | phishing | 35 | SPF failed |
| phishing/sample-12132.eml | phishing | 35 | SPF failed |
| phishing/sample-12145.eml | phishing | 20 | No DKIM signature |
| phishing/sample-1215.eml | phishing | 35 | SPF failed |
| phishing/sample-12162.eml | phishing | 0 | - |
| phishing/sample-12172.eml | phishing | 35 | Dangerous attachment |
| phishing/sample-12181.eml | phishing | 35 | SPF failed; Missing From address |
| phishing/sample-12183.eml | phishing | 35 | SPF failed |
| phishing/sample-1219.eml | phishing | 35 | SPF failed |
| phishing/sample-1220.eml | phishing | 35 | SPF failed |
| phishing/sample-12208.eml | phishing | 35 | SPF failed |
| phishing/sample-1221.eml | phishing | 35 | SPF failed |
| phishing/sample-12220.eml | phishing | 35 | SPF failed |
| phishing/sample-12235.eml | phishing | 40 | Deceptive link in the body; No DKIM signature |
| phishing/sample-12238.eml | phishing | 35 | SPF failed |
| phishing/sample-12244.eml | phishing | 35 | SPF failed |
| phishing/sample-12254.eml | phishing | 40 | Deceptive link in the body; No DKIM signature |
| phishing/sample-12257.eml | phishing | 40 | Deceptive link in the body; No DKIM signature |
| phishing/sample-12263.eml | phishing | 35 | SPF failed |
| phishing/sample-12265.eml | phishing | 35 | SPF failed |
| phishing/sample-12271.eml | phishing | 40 | Deceptive link in the body; No DKIM signature |
| phishing/sample-12286.eml | phishing | 35 | SPF failed |
| phishing/sample-12309.eml | phishing | 5 | - |
| phishing/sample-12345.eml | phishing | 45 | Reply-To differs from From; No DKIM signature; Return-Path differs from From |
| phishing/sample-12347.eml | phishing | 5 | - |
| phishing/sample-12349.eml | phishing | 30 | Deceptive link in the body |
| phishing/sample-1237.eml | phishing | 25 | SPF soft-fail; No DKIM signature |
| phishing/sample-211.eml | phishing | 0 | - |
| phishing/sample-2122.eml | phishing | 15 | - |
| phishing/sample-2126.eml | phishing | 35 | SPF failed |
| phishing/sample-2128.eml | phishing | 35 | SPF failed |
| phishing/sample-2131.eml | phishing | 35 | SPF failed |
| phishing/sample-2135.eml | phishing | 35 | SPF failed |
| phishing/sample-2139.eml | phishing | 35 | SPF failed |
| phishing/sample-2140.eml | phishing | 35 | SPF failed |
| phishing/sample-2142.eml | phishing | 35 | SPF failed |
| phishing/sample-2144.eml | phishing | 35 | SPF failed |
| phishing/sample-2148.eml | phishing | 35 | SPF failed |
| phishing/sample-2151.eml | phishing | 35 | SPF failed |
| phishing/sample-2196.eml | phishing | 35 | SPF failed |
| phishing/sample-2198.eml | phishing | 35 | SPF failed |
| phishing/sample-22.eml | phishing | 35 | SPF failed |
| phishing/sample-2215.eml | phishing | 35 | SPF failed |
| phishing/sample-2216.eml | phishing | 30 | No DKIM signature; Return-Path differs from From |
| phishing/sample-2217.eml | phishing | 30 | No DKIM signature; Return-Path differs from From |
| phishing/sample-2218.eml | phishing | 5 | - |
| phishing/sample-2221.eml | phishing | 20 | Reply-To differs from From |
| phishing/sample-2227.eml | phishing | 20 | Reply-To differs from From |
| phishing/sample-2281.eml | phishing | 45 | Deceptive links in the body; No DKIM signature; Pressure / urgency language |
| phishing/sample-2292.eml | phishing | 20 | No DKIM signature |
| phishing/sample-2344.eml | phishing | 35 | SPF failed |
| phishing/sample-2346.eml | phishing | 35 | SPF failed |
| phishing/sample-2349.eml | phishing | 35 | SPF failed |
| phishing/sample-24.eml | phishing | 35 | SPF failed |
| phishing/sample-2400.eml | phishing | 15 | - |
| phishing/sample-2401.eml | phishing | 35 | SPF failed |
| phishing/sample-2403.eml | phishing | 45 | Deceptive links in the body; No DKIM signature; Pressure / urgency language |
| phishing/sample-2498.eml | phishing | 40 | Reply-To differs from From; No DKIM signature |
| phishing/sample-2565.eml | phishing | 15 | No DKIM signature |
| phishing/sample-260.eml | phishing | 30 | DKIM failed |
| phishing/sample-2738.eml | phishing | 10 | No DKIM signature |
| phishing/sample-2817.eml | phishing | 10 | - |
| phishing/sample-2847.eml | phishing | 10 | No DKIM signature |
| phishing/sample-2855.eml | phishing | 10 | No DKIM signature |
| phishing/sample-3086.eml | phishing | 20 | Reply-To differs from From |
| phishing/sample-3101.eml | phishing | 35 | DKIM failed; Suspicious links in the body |
| phishing/sample-3126.eml | phishing | 15 | No DKIM signature |
| phishing/sample-3134.eml | phishing | 10 | No DKIM signature |
| phishing/sample-3150.eml | phishing | 45 | SPF failed; No DKIM signature; Suspicious links in the body |
| phishing/sample-3205.eml | phishing | 10 | Missing From address |
| phishing/sample-3221.eml | phishing | 15 | No DKIM signature |
| phishing/sample-323.eml | phishing | 35 | SPF failed |
| phishing/sample-3251.eml | phishing | 20 | Pressure / urgency language |
| phishing/sample-329.eml | phishing | 35 | SPF failed |
| phishing/sample-3327.eml | phishing | 15 | No DKIM signature |
| phishing/sample-3346.eml | phishing | 0 | - |
| phishing/sample-3365.eml | phishing | 10 | Return-Path differs from From |
| phishing/sample-3414.eml | phishing | 30 | No DKIM signature; Missing From address; No Received headers |
| phishing/sample-3421.eml | phishing | 25 | No DKIM signature; Suspicious links in the body |
| phishing/sample-3435.eml | phishing | 45 | SPF failed; No DKIM signature; Pressure / urgency language |
| phishing/sample-3453.eml | phishing | 0 | - |
| phishing/sample-3454.eml | phishing | 20 | Reply-To differs from From |
| phishing/sample-3491.eml | phishing | 25 | No DKIM signature; Suspicious links in the body |
| phishing/sample-351.eml | phishing | 35 | SPF failed |
| phishing/sample-3529.eml | phishing | 25 | DKIM failed |
| phishing/sample-3565.eml | phishing | 25 | No DKIM signature; Return-Path differs from From |
| phishing/sample-3601.eml | phishing | 25 | SPF soft-fail; No DKIM signature |
| phishing/sample-3602.eml | phishing | 25 | No DKIM signature; Suspicious links in the body |
| phishing/sample-3621.eml | phishing | 35 | SPF failed; No DKIM signature |
| phishing/sample-3640.eml | phishing | 15 | No DKIM signature |
| phishing/sample-3645.eml | phishing | 15 | Return-Path differs from From |
| phishing/sample-3656.eml | phishing | 35 | SPF failed; No DKIM signature |
| phishing/sample-3738.eml | phishing | 35 | SPF failed; No DKIM signature |
| phishing/sample-3763.eml | phishing | 35 | SPF failed; No DKIM signature |
| phishing/sample-3770.eml | phishing | 15 | No DKIM signature |
| phishing/sample-3782.eml | phishing | 35 | SPF failed; No DKIM signature |
| phishing/sample-3784.eml | phishing | 15 | No DKIM signature |
| phishing/sample-3786.eml | phishing | 10 | Missing From address |
| phishing/sample-380.eml | phishing | 35 | SPF failed |
| phishing/sample-3800.eml | phishing | 35 | SPF failed |
| phishing/sample-3812.eml | phishing | 45 | SPF failed; No DKIM signature; Suspicious links in the body |
| phishing/sample-3813.eml | phishing | 40 | Deceptive link in the body; No DKIM signature |
| phishing/sample-3822.eml | phishing | 20 | Return-Path differs from From |
| phishing/sample-3828.eml | phishing | 15 | No DKIM signature |
| phishing/sample-3851.eml | phishing | 35 | SPF failed; No DKIM signature |
| phishing/sample-3853.eml | phishing | 20 | Missing From address; Suspicious links in the body |
| phishing/sample-3863.eml | phishing | 15 | No DKIM signature |
| phishing/sample-3865.eml | phishing | 15 | No DKIM signature |
| phishing/sample-3867.eml | phishing | 15 | No DKIM signature |
| phishing/sample-3877.eml | phishing | 40 | Deceptive link in the body; No DKIM signature |
| phishing/sample-3879.eml | phishing | 35 | SPF failed; No DKIM signature |
| phishing/sample-3890.eml | phishing | 5 | - |
| phishing/sample-3892.eml | phishing | 5 | - |
| phishing/sample-3903.eml | phishing | 5 | - |
| phishing/sample-3917.eml | phishing | 30 | No DKIM signature; Suspicious links in the body |
| phishing/sample-3920.eml | phishing | 5 | - |
| phishing/sample-3932.eml | phishing | 20 | No DKIM signature; Suspicious links in the body |
| phishing/sample-3934.eml | phishing | 35 | SPF failed; No DKIM signature |
| phishing/sample-3948.eml | phishing | 15 | No DKIM signature |
| phishing/sample-3973.eml | phishing | 15 | No DKIM signature |
| phishing/sample-3987.eml | phishing | 25 | DKIM failed |
| phishing/sample-3999.eml | phishing | 35 | SPF failed; No DKIM signature |
| phishing/sample-4000.eml | phishing | 15 | No DKIM signature |
| phishing/sample-4014.eml | phishing | 15 | Return-Path differs from From |
| phishing/sample-4017.eml | phishing | 15 | Return-Path differs from From |
| phishing/sample-4019.eml | phishing | 10 | Missing From address |
| phishing/sample-4026.eml | phishing | 40 | Deceptive link in the body; No DKIM signature |
| phishing/sample-4028.eml | phishing | 35 | Deceptive link in the body; No DKIM signature |
| phishing/sample-4041.eml | phishing | 20 | Reply-To differs from From |
| phishing/sample-4051.eml | phishing | 15 | No DKIM signature |
| phishing/sample-4053.eml | phishing | 25 | No DKIM signature; Return-Path differs from From |
| phishing/sample-4056.eml | phishing | 15 | Return-Path differs from From |
| phishing/sample-4058.eml | phishing | 40 | Deceptive link in the body; No DKIM signature |
| phishing/sample-4065.eml | phishing | 40 | Deceptive link in the body; No DKIM signature |
| phishing/sample-4067.eml | phishing | 40 | Deceptive link in the body; No DKIM signature |
| phishing/sample-407.eml | phishing | 35 | SPF failed |
| phishing/sample-4073.eml | phishing | 5 | - |
| phishing/sample-4079.eml | phishing | 35 | SPF failed; No DKIM signature |
| phishing/sample-4080.eml | phishing | 35 | SPF failed; No DKIM signature |
| phishing/sample-4087.eml | phishing | 40 | Deceptive link in the body; No DKIM signature |
| phishing/sample-4099.eml | phishing | 35 | SPF failed; No DKIM signature |
| phishing/sample-4105.eml | phishing | 40 | Deceptive link in the body; No DKIM signature |
| phishing/sample-4111.eml | phishing | 15 | No DKIM signature |
| phishing/sample-4127.eml | phishing | 15 | No DKIM signature |
| phishing/sample-4128.eml | phishing | 15 | No DKIM signature |
| phishing/sample-4134.eml | phishing | 15 | No DKIM signature |
| phishing/sample-4136.eml | phishing | 40 | Deceptive link in the body; No DKIM signature |
| phishing/sample-4139.eml | phishing | 35 | SPF failed; No DKIM signature |
| phishing/sample-4141.eml | phishing | 0 | - |
| phishing/sample-4148.eml | phishing | 40 | Deceptive link in the body; No DKIM signature |
| phishing/sample-4152.eml | phishing | 30 | Dangerous attachment |
| phishing/sample-416.eml | phishing | 30 | No DKIM signature; Return-Path differs from From |
| phishing/sample-4168.eml | phishing | 15 | No DKIM signature |
| phishing/sample-4195.eml | phishing | 40 | Deceptive link in the body; No DKIM signature |
| phishing/sample-4208.eml | phishing | 10 | No DKIM signature |
| phishing/sample-4233.eml | phishing | 40 | Deceptive link in the body; No DKIM signature |
| phishing/sample-4247.eml | phishing | 35 | SPF failed; No DKIM signature |
| phishing/sample-4262.eml | phishing | 15 | No DKIM signature |
| phishing/sample-4272.eml | phishing | 10 | Suspicious links in the body |
| phishing/sample-4276.eml | phishing | 40 | Deceptive link in the body; No DKIM signature |
| phishing/sample-4286.eml | phishing | 10 | Missing From address |
| phishing/sample-429.eml | phishing | 35 | SPF failed |
| phishing/sample-43.eml | phishing | 35 | SPF failed |
| phishing/sample-4300.eml | phishing | 25 | DKIM failed |
| phishing/sample-4312.eml | phishing | 5 | - |
| phishing/sample-4341.eml | phishing | 30 | No DKIM signature; Return-Path differs from From |
| phishing/sample-4357.eml | phishing | 5 | - |
| phishing/sample-4370.eml | phishing | 15 | No DKIM signature |
| phishing/sample-4382.eml | phishing | 15 | No DKIM signature |
| phishing/sample-4396.eml | phishing | 15 | No DKIM signature |
| phishing/sample-4398.eml | phishing | 5 | - |
| phishing/sample-4399.eml | phishing | 5 | - |
| phishing/sample-4411.eml | phishing | 15 | No DKIM signature |
| phishing/sample-4422.eml | phishing | 15 | No DKIM signature |
| phishing/sample-4425.eml | phishing | 0 | - |
| phishing/sample-4493.eml | phishing | 5 | - |
| phishing/sample-4798.eml | phishing | 35 | Deceptive link in the body; No DKIM signature |
| phishing/sample-4830.eml | phishing | 45 | DMARC failed |
| phishing/sample-4874.eml | phishing | 25 | Return-Path differs from From; Pressure / urgency language |
| phishing/sample-5147.eml | phishing | 15 | No DKIM signature |
| phishing/sample-5169.eml | phishing | 5 | - |
| phishing/sample-5179.eml | phishing | 30 | No DKIM signature; Return-Path differs from From |
| phishing/sample-520.eml | phishing | 35 | SPF failed |
| phishing/sample-5211.eml | phishing | 15 | No DKIM signature |
| phishing/sample-5221.eml | phishing | 25 | No DKIM signature; Suspicious links in the body |
| phishing/sample-5435.eml | phishing | 10 | Missing From address |
| phishing/sample-5445.eml | phishing | 25 | No DKIM signature; Suspicious links in the body |
| phishing/sample-5457.eml | phishing | 15 | Suspicious links in the body |
| phishing/sample-5467.eml | phishing | 35 | SPF failed; No DKIM signature |
| phishing/sample-5489.eml | phishing | 25 | No DKIM signature; Suspicious links in the body |
| phishing/sample-551.eml | phishing | 35 | SPF failed |
| phishing/sample-5797.eml | phishing | 35 | SPF failed; No DKIM signature |
| phishing/sample-5982.eml | phishing | 15 | No DKIM signature |
| phishing/sample-5990.eml | phishing | 15 | No DKIM signature |
| phishing/sample-6013.eml | phishing | 45 | SPF failed; DKIM failed |
| phishing/sample-6070.eml | phishing | 25 | No DKIM signature; Return-Path differs from From |
| phishing/sample-6079.eml | phishing | 15 | No DKIM signature |
| phishing/sample-6213.eml | phishing | 25 | No DKIM signature; Return-Path differs from From |
| phishing/sample-623.eml | phishing | 40 | Reply-To differs from From; Return-Path differs from From |
| phishing/sample-6238.eml | phishing | 25 | DKIM failed |
| phishing/sample-6254.eml | phishing | 30 | No DKIM signature; Return-Path differs from From |
| phishing/sample-6262.eml | phishing | 20 | No DKIM signature |
| phishing/sample-6270.eml | phishing | 15 | No DKIM signature |
| phishing/sample-6287.eml | phishing | 40 | Reply-To differs from From; Return-Path differs from From |
| phishing/sample-6295.eml | phishing | 35 | DKIM failed; Suspicious links in the body |
| phishing/sample-7059.eml | phishing | 30 | Deceptive link in the body |
| phishing/sample-7075.eml | phishing | 25 | No DKIM signature; Suspicious links in the body |
| phishing/sample-7083.eml | phishing | 35 | DKIM failed; Missing From address |
| phishing/sample-7091.eml | phishing | 5 | - |
| phishing/sample-71.eml | phishing | 15 | - |
| phishing/sample-7107.eml | phishing | 5 | - |
| phishing/sample-7115.eml | phishing | 25 | No DKIM signature; Return-Path differs from From |
| phishing/sample-7123.eml | phishing | 25 | Suspicious links in the body |
| phishing/sample-714.eml | phishing | 15 | No DKIM signature |
| phishing/sample-7148.eml | phishing | 25 | No DKIM signature; Return-Path differs from From |
| phishing/sample-7156.eml | phishing | 35 | DKIM failed; Missing From address |
| phishing/sample-7164.eml | phishing | 35 | Reply-To differs from From; Pressure / urgency language |
| phishing/sample-7172.eml | phishing | 35 | DKIM failed; Missing From address |
| phishing/sample-7180.eml | phishing | 30 | Reply-To differs from From; No DKIM signature |
| phishing/sample-7186.eml | phishing | 35 | DKIM failed; Missing From address |
| phishing/sample-7194.eml | phishing | 15 | No DKIM signature |
| phishing/sample-7201.eml | phishing | 10 | No DKIM signature |
| phishing/sample-7242.eml | phishing | 15 | No DKIM signature |
| phishing/sample-7267.eml | phishing | 25 | No DKIM signature; Missing From address |
| phishing/sample-7291.eml | phishing | 25 | No DKIM signature; Return-Path differs from From |
| phishing/sample-7409.eml | phishing | 15 | No DKIM signature |
| phishing/sample-7417.eml | phishing | 25 | No DKIM signature; Missing From address |
| phishing/sample-7425.eml | phishing | 0 | - |
| phishing/sample-7438.eml | phishing | 0 | - |
| phishing/sample-7443.eml | phishing | 30 | No DKIM signature; Return-Path differs from From |
| phishing/sample-745.eml | phishing | 35 | SPF failed |
| phishing/sample-7451.eml | phishing | 10 | Missing From address |
| phishing/sample-7458.eml | phishing | 40 | Deceptive link in the body; No DKIM signature |
| phishing/sample-7466.eml | phishing | 20 | No DKIM signature |
| phishing/sample-7474.eml | phishing | 15 | Pressure / urgency language |
| phishing/sample-7506.eml | phishing | 5 | - |
| phishing/sample-7514.eml | phishing | 35 | DKIM failed; Missing From address |
| phishing/sample-7522.eml | phishing | 15 | Return-Path differs from From |
| phishing/sample-7539.eml | phishing | 25 | No DKIM signature; Suspicious links in the body |
| phishing/sample-7770.eml | phishing | 30 | Reply-To differs from From; No DKIM signature |
| phishing/sample-7785.eml | phishing | 40 | DMARC failed |
| phishing/sample-8014.eml | phishing | 10 | - |
| phishing/sample-8029.eml | phishing | 15 | Return-Path differs from From |
| phishing/sample-8295.eml | phishing | 10 | - |
| phishing/sample-8447.eml | phishing | 15 | No DKIM signature |
| phishing/sample-8455.eml | phishing | 25 | DKIM failed |
| phishing/sample-8461.eml | phishing | 0 | - |
| phishing/sample-8468.eml | phishing | 10 | - |
| phishing/sample-8474.eml | phishing | 25 | No DKIM signature; Return-Path differs from From |
| phishing/sample-8489.eml | phishing | 15 | No DKIM signature |
| phishing/sample-8498.eml | phishing | 0 | - |
| phishing/sample-8500.eml | phishing | 5 | - |
| phishing/sample-8503.eml | phishing | 25 | SPF soft-fail; No DKIM signature |
| phishing/sample-8509.eml | phishing | 15 | - |
| phishing/sample-8515.eml | phishing | 5 | - |
| phishing/sample-8521.eml | phishing | 25 | No DKIM signature; Suspicious links in the body |
| phishing/sample-8528.eml | phishing | 30 | No DKIM signature; Return-Path differs from From |
| phishing/sample-8537.eml | phishing | 10 | - |
| phishing/sample-8542.eml | phishing | 45 | Reply-To differs from From; No DKIM signature; Suspicious links in the body |
| phishing/sample-8546.eml | phishing | 10 | No DKIM signature |
| phishing/sample-8549.eml | phishing | 15 | - |
| phishing/sample-8555.eml | phishing | 25 | No DKIM signature; Return-Path differs from From |
| phishing/sample-8563.eml | phishing | 15 | Return-Path differs from From |
| phishing/sample-8579.eml | phishing | 0 | - |
| phishing/sample-8585.eml | phishing | 10 | No DKIM signature |
| phishing/sample-86.eml | phishing | 35 | SPF failed |
| phishing/sample-8605.eml | phishing | 5 | - |
| phishing/sample-8611.eml | phishing | 15 | - |
| phishing/sample-8626.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-8632.eml | phishing | 15 | - |
| phishing/sample-8639.eml | phishing | 25 | No DKIM signature; Return-Path differs from From |
| phishing/sample-8872.eml | phishing | 5 | - |
| phishing/sample-8879.eml | phishing | 20 | No DKIM signature; Return-Path differs from From |
| phishing/sample-8891.eml | phishing | 5 | - |
| phishing/sample-8898.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9050.eml | phishing | 15 | Suspicious links in the body |
| phishing/sample-9052.eml | phishing | 0 | - |
| phishing/sample-9059.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9065.eml | phishing | 5 | - |
| phishing/sample-907.eml | phishing | 35 | SPF failed; Missing From address |
| phishing/sample-9071.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9076.eml | phishing | 5 | - |
| phishing/sample-9078.eml | phishing | 15 | Suspicious links in the body |
| phishing/sample-9082.eml | phishing | 20 | Reply-To differs from From |
| phishing/sample-9084.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9089.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9090.eml | phishing | 15 | - |
| phishing/sample-9095.eml | phishing | 15 | Suspicious links in the body |
| phishing/sample-9097.eml | phishing | 40 | Deceptive link in the body; No DKIM signature |
| phishing/sample-9100.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9102.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9107.eml | phishing | 45 | Deceptive link in the body; Pressure / urgency language |
| phishing/sample-9109.eml | phishing | 15 | Suspicious links in the body |
| phishing/sample-9113.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9115.eml | phishing | 5 | - |
| phishing/sample-912.eml | phishing | 35 | SPF failed; Missing From address |
| phishing/sample-9121.eml | phishing | 15 | Suspicious links in the body |
| phishing/sample-9126.eml | phishing | 5 | - |
| phishing/sample-9132.eml | phishing | 5 | - |
| phishing/sample-9134.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9139.eml | phishing | 15 | Suspicious links in the body |
| phishing/sample-9140.eml | phishing | 20 | Pressure / urgency language |
| phishing/sample-9145.eml | phishing | 5 | - |
| phishing/sample-9147.eml | phishing | 40 | Reply-To differs from From; No DKIM signature |
| phishing/sample-9151.eml | phishing | 25 | No DKIM signature; Missing From address |
| phishing/sample-9153.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9158.eml | phishing | 40 | Reply-To differs from From; No DKIM signature |
| phishing/sample-916.eml | phishing | 35 | SPF failed; Missing From address |
| phishing/sample-9166.eml | phishing | 15 | - |
| phishing/sample-9170.eml | phishing | 5 | - |
| phishing/sample-9172.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9177.eml | phishing | 40 | DMARC failed |
| phishing/sample-9179.eml | phishing | 5 | - |
| phishing/sample-9183.eml | phishing | 5 | - |
| phishing/sample-9185.eml | phishing | 0 | - |
| phishing/sample-919.eml | phishing | 35 | SPF failed; Missing From address |
| phishing/sample-9191.eml | phishing | 40 | Deceptive link in the body; No DKIM signature |
| phishing/sample-9193.eml | phishing | 10 | - |
| phishing/sample-9198.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-92.eml | phishing | 0 | - |
| phishing/sample-9201.eml | phishing | 20 | No DKIM signature |
| phishing/sample-9203.eml | phishing | 35 | Reply-To differs from From; Suspicious links in the body |
| phishing/sample-9205.eml | phishing | 10 | - |
| phishing/sample-9208.eml | phishing | 5 | - |
| phishing/sample-921.eml | phishing | 35 | SPF failed; Missing From address |
| phishing/sample-9211.eml | phishing | 5 | - |
| phishing/sample-9214.eml | phishing | 15 | - |
| phishing/sample-9216.eml | phishing | 35 | Reply-To differs from From; Suspicious links in the body |
| phishing/sample-9220.eml | phishing | 40 | Reply-To differs from From; No DKIM signature |
| phishing/sample-9227.eml | phishing | 15 | Suspicious links in the body |
| phishing/sample-9229.eml | phishing | 10 | Suspicious links in the body |
| phishing/sample-9233.eml | phishing | 45 | Reply-To differs from From; No DKIM signature; Return-Path differs from From |
| phishing/sample-9235.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-924.eml | phishing | 35 | SPF failed; Missing From address |
| phishing/sample-9241.eml | phishing | 15 | Return-Path differs from From |
| phishing/sample-9246.eml | phishing | 35 | Deceptive link in the body; No DKIM signature |
| phishing/sample-9252.eml | phishing | 5 | - |
| phishing/sample-9254.eml | phishing | 25 | No DKIM signature; Return-Path differs from From |
| phishing/sample-9259.eml | phishing | 0 | - |
| phishing/sample-9260.eml | phishing | 40 | Deceptive links in the body; No DKIM signature |
| phishing/sample-9265.eml | phishing | 35 | Reply-To differs from From; No DKIM signature |
| phishing/sample-9267.eml | phishing | 10 | - |
| phishing/sample-9271.eml | phishing | 5 | - |
| phishing/sample-9273.eml | phishing | 10 | - |
| phishing/sample-9278.eml | phishing | 15 | Suspicious links in the body |
| phishing/sample-928.eml | phishing | 35 | SPF failed; Missing From address |
| phishing/sample-9284.eml | phishing | 5 | - |
| phishing/sample-9286.eml | phishing | 35 | Reply-To differs from From; Suspicious links in the body |
| phishing/sample-9292.eml | phishing | 10 | - |
| phishing/sample-9297.eml | phishing | 35 | Reply-To differs from From; Suspicious links in the body |
| phishing/sample-9299.eml | phishing | 5 | - |
| phishing/sample-9302.eml | phishing | 40 | Deceptive links in the body; No DKIM signature |
| phishing/sample-9304.eml | phishing | 10 | - |
| phishing/sample-9309.eml | phishing | 45 | Reply-To differs from From; No DKIM signature; Return-Path differs from From |
| phishing/sample-9315.eml | phishing | 0 | - |
| phishing/sample-9317.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9321.eml | phishing | 35 | Deceptive link in the body; No DKIM signature |
| phishing/sample-9323.eml | phishing | 5 | - |
| phishing/sample-9328.eml | phishing | 35 | No DKIM signature; Return-Path differs from From; Pressure / urgency language |
| phishing/sample-933.eml | phishing | 35 | SPF failed; Missing From address |
| phishing/sample-9336.eml | phishing | 35 | Reply-To differs from From; Suspicious links in the body |
| phishing/sample-9340.eml | phishing | 10 | Missing From address |
| phishing/sample-9342.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9347.eml | phishing | 35 | Reply-To differs from From; Suspicious links in the body |
| phishing/sample-9349.eml | phishing | 35 | Deceptive links in the body; No DKIM signature |
| phishing/sample-9353.eml | phishing | 5 | - |
| phishing/sample-9355.eml | phishing | 0 | - |
| phishing/sample-936.eml | phishing | 25 | DKIM failed |
| phishing/sample-9361.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9366.eml | phishing | 5 | - |
| phishing/sample-9368.eml | phishing | 5 | - |
| phishing/sample-9372.eml | phishing | 5 | - |
| phishing/sample-9374.eml | phishing | 5 | - |
| phishing/sample-9379.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9380.eml | phishing | 5 | - |
| phishing/sample-9385.eml | phishing | 10 | Missing From address |
| phishing/sample-9387.eml | phishing | 35 | Reply-To differs from From; Suspicious links in the body |
| phishing/sample-9391.eml | phishing | 5 | - |
| phishing/sample-9393.eml | phishing | 40 | Reply-To differs from From; No DKIM signature |
| phishing/sample-9398.eml | phishing | 40 | Deceptive link in the body; No DKIM signature |
| phishing/sample-94.eml | phishing | 35 | SPF failed |
| phishing/sample-9403.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9405.eml | phishing | 40 | Deceptive links in the body; No DKIM signature |
| phishing/sample-941.eml | phishing | 35 | SPF failed |
| phishing/sample-9411.eml | phishing | 10 | - |
| phishing/sample-9416.eml | phishing | 25 | DKIM failed |
| phishing/sample-9418.eml | phishing | 10 | Missing From address |
| phishing/sample-9422.eml | phishing | 10 | - |
| phishing/sample-9424.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9429.eml | phishing | 10 | Missing From address |
| phishing/sample-9430.eml | phishing | 35 | Deceptive link in the body; No DKIM signature |
| phishing/sample-9435.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9437.eml | phishing | 25 | DKIM failed |
| phishing/sample-9441.eml | phishing | 10 | - |
| phishing/sample-9443.eml | phishing | 10 | - |
| phishing/sample-9448.eml | phishing | 10 | - |
| phishing/sample-9454.eml | phishing | 20 | No DKIM signature |
| phishing/sample-9456.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9460.eml | phishing | 25 | DKIM failed |
| phishing/sample-9462.eml | phishing | 10 | Missing From address |
| phishing/sample-9467.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9469.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9473.eml | phishing | 10 | Missing From address |
| phishing/sample-9475.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-948.eml | phishing | 35 | SPF failed |
| phishing/sample-9481.eml | phishing | 10 | - |
| phishing/sample-9486.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9488.eml | phishing | 30 | DKIM failed |
| phishing/sample-9492.eml | phishing | 5 | - |
| phishing/sample-9499.eml | phishing | 5 | - |
| phishing/sample-9504.eml | phishing | 25 | No DKIM signature; Return-Path differs from From |
| phishing/sample-9506.eml | phishing | 15 | Suspicious links in the body |
| phishing/sample-9510.eml | phishing | 25 | No DKIM signature; Return-Path differs from From |
| phishing/sample-9512.eml | phishing | 15 | Suspicious links in the body |
| phishing/sample-9517.eml | phishing | 5 | - |
| phishing/sample-9519.eml | phishing | 15 | Suspicious links in the body |
| phishing/sample-9523.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9525.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9527.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9531.eml | phishing | 15 | Suspicious links in the body |
| phishing/sample-9533.eml | phishing | 10 | - |
| phishing/sample-9536.eml | phishing | 10 | - |
| phishing/sample-9538.eml | phishing | 15 | - |
| phishing/sample-9542.eml | phishing | 35 | No DKIM signature; Return-Path differs from From; Pressure / urgency language |
| phishing/sample-9544.eml | phishing | 45 | Reply-To differs from From; No DKIM signature; Return-Path differs from From |
| phishing/sample-9546.eml | phishing | 10 | - |
| phishing/sample-9549.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9550.eml | phishing | 15 | - |
| phishing/sample-9555.eml | phishing | 25 | DKIM failed |
| phishing/sample-9557.eml | phishing | 40 | Deceptive link in the body; No DKIM signature |
| phishing/sample-9561.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9563.eml | phishing | 25 | No DKIM signature; Return-Path differs from From |
| phishing/sample-9568.eml | phishing | 5 | - |
| phishing/sample-9574.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9576.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9580.eml | phishing | 15 | Return-Path differs from From |
| phishing/sample-9582.eml | phishing | 10 | No DKIM signature |
| phishing/sample-9587.eml | phishing | 30 | DKIM failed |
| phishing/sample-9589.eml | phishing | 15 | No DKIM signature |
| phishing/sample-9593.eml | phishing | 15 | Suspicious links in the body |
| phishing/sample-96.eml | phishing | 45 | Reply-To differs from From; No DKIM signature; Return-Path differs from From |
| phishing/sample-9600.eml | phishing | 15 | No DKIM signature |
| phishing/sample-9605.eml | phishing | 15 | No DKIM signature |
| phishing/sample-9607.eml | phishing | 20 | Reply-To differs from From |
| phishing/sample-9611.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9613.eml | phishing | 5 | - |
| phishing/sample-9618.eml | phishing | 20 | Reply-To differs from From |
| phishing/sample-962.eml | phishing | 35 | SPF failed; Missing From address |
| phishing/sample-9624.eml | phishing | 10 | - |
| phishing/sample-9626.eml | phishing | 10 | - |
| phishing/sample-9630.eml | phishing | 10 | - |
| phishing/sample-9632.eml | phishing | 15 | Suspicious links in the body |
| phishing/sample-9637.eml | phishing | 15 | - |
| phishing/sample-9639.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9643.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9645.eml | phishing | 20 | No DKIM signature |
| phishing/sample-9651.eml | phishing | 0 | - |
| phishing/sample-9656.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9658.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9664.eml | phishing | 5 | - |
| phishing/sample-9669.eml | phishing | 15 | Suspicious links in the body |
| phishing/sample-9670.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9675.eml | phishing | 15 | Suspicious links in the body |
| phishing/sample-9677.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9681.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9683.eml | phishing | 5 | - |
| phishing/sample-9688.eml | phishing | 25 | DKIM failed |
| phishing/sample-9694.eml | phishing | 25 | No DKIM signature; Return-Path differs from From |
| phishing/sample-9696.eml | phishing | 45 | Reply-To differs from From; No DKIM signature; Return-Path differs from From |
| phishing/sample-970.eml | phishing | 35 | SPF failed; Missing From address |
| phishing/sample-9701.eml | phishing | 25 | No DKIM signature; Return-Path differs from From |
| phishing/sample-9706.eml | phishing | 0 | - |
| phishing/sample-9708.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9712.eml | phishing | 5 | - |
| phishing/sample-9714.eml | phishing | 5 | - |
| phishing/sample-9719.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9720.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9725.eml | phishing | 10 | - |
| phishing/sample-9727.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9731.eml | phishing | 40 | Deceptive link in the body; No DKIM signature |
| phishing/sample-9733.eml | phishing | 15 | No DKIM signature |
| phishing/sample-9738.eml | phishing | 40 | Deceptive link in the body; No DKIM signature |
| phishing/sample-974.eml | phishing | 35 | SPF failed |
| phishing/sample-9744.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9746.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9750.eml | phishing | 15 | No DKIM signature |
| phishing/sample-9752.eml | phishing | 5 | - |
| phishing/sample-9757.eml | phishing | 15 | No DKIM signature |
| phishing/sample-9759.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9763.eml | phishing | 5 | - |
| phishing/sample-9765.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-977.eml | phishing | 5 | - |
| phishing/sample-9771.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9776.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9778.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9782.eml | phishing | 20 | No DKIM signature; Return-Path differs from From |
| phishing/sample-9784.eml | phishing | 20 | Reply-To differs from From |
| phishing/sample-9789.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9790.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9795.eml | phishing | 25 | SPF soft-fail |
| phishing/sample-9797.eml | phishing | 10 | - |
| phishing/sample-9800.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9802.eml | phishing | 15 | No DKIM signature |
| phishing/sample-9807.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9809.eml | phishing | 10 | - |
| phishing/sample-9813.eml | phishing | 15 | No DKIM signature |
| phishing/sample-9815.eml | phishing | 15 | No DKIM signature |
| phishing/sample-982.eml | phishing | 35 | SPF failed |
| phishing/sample-9821.eml | phishing | 10 | - |
| phishing/sample-9826.eml | phishing | 30 | SPF soft-fail; Return-Path differs from From |
| phishing/sample-9828.eml | phishing | 45 | Reply-To differs from From; No DKIM signature; Return-Path differs from From |
| phishing/sample-9832.eml | phishing | 10 | No DKIM signature |
| phishing/sample-9834.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9839.eml | phishing | 35 | No DKIM signature; Return-Path differs from From; Pressure / urgency language |
| phishing/sample-9840.eml | phishing | 0 | - |
| phishing/sample-9845.eml | phishing | 15 | No DKIM signature |
| phishing/sample-9847.eml | phishing | 15 | No DKIM signature |
| phishing/sample-9851.eml | phishing | 0 | - |
| phishing/sample-9853.eml | phishing | 15 | No DKIM signature |
| phishing/sample-9858.eml | phishing | 15 | Suspicious links in the body |
| phishing/sample-986.eml | phishing | 35 | SPF failed |
| phishing/sample-9864.eml | phishing | 15 | No DKIM signature |
| phishing/sample-9866.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9870.eml | phishing | 30 | DKIM failed |
| phishing/sample-9872.eml | phishing | 15 | No DKIM signature |
| phishing/sample-9877.eml | phishing | 15 | No DKIM signature |
| phishing/sample-9879.eml | phishing | 15 | No DKIM signature |
| phishing/sample-9883.eml | phishing | 10 | - |
| phishing/sample-9885.eml | phishing | 30 | DKIM failed |
| phishing/sample-9887.eml | phishing | 35 | No DKIM signature; Return-Path differs from From; Pressure / urgency language |
| phishing/sample-989.eml | phishing | 0 | - |
| phishing/sample-9891.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9893.eml | phishing | 25 | DKIM failed |
| phishing/sample-9896.eml | phishing | 35 | Reply-To differs from From; Suspicious links in the body |
| phishing/sample-9898.eml | phishing | 20 | Reply-To differs from From |
| phishing/sample-99.eml | phishing | 40 | Reply-To differs from From; No DKIM signature |
| phishing/sample-9901.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9903.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9905.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9908.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9911.eml | phishing | 25 | No DKIM signature; Return-Path differs from From |
| phishing/sample-9914.eml | phishing | 45 | Deceptive link in the body; No DKIM signature |
| phishing/sample-9916.eml | phishing | 25 | Reply-To differs from From |
| phishing/sample-9920.eml | phishing | 10 | - |
| phishing/sample-9922.eml | phishing | 0 | - |
| phishing/sample-9927.eml | phishing | 40 | Deceptive links in the body; No DKIM signature |
| phishing/sample-9929.eml | phishing | 15 | No DKIM signature |
| phishing/sample-9935.eml | phishing | 15 | No DKIM signature |
| phishing/sample-994.eml | phishing | 35 | Deceptive links in the body; No DKIM signature |
| phishing/sample-9941.eml | phishing | 10 | - |
| phishing/sample-9946.eml | phishing | 30 | DKIM failed |
| phishing/sample-9947.eml | phishing | 15 | - |
| phishing/sample-9948.eml | phishing | 35 | Reply-To differs from From; Suspicious links in the body |
| phishing/sample-9955.eml | phishing | 20 | No DKIM signature |
| phishing/sample-9961.eml | phishing | 10 | - |
| phishing/sample-9968.eml | phishing | 35 | No DKIM signature; Return-Path differs from From; Pressure / urgency language |
| phishing/sample-9974.eml | phishing | 10 | - |
| phishing/sample-9980.eml | phishing | 0 | - |
| phishing/sample-9985.eml | phishing | 10 | - |
| phishing/sample-9991.eml | phishing | 40 | Reply-To differs from From; No DKIM signature |
| phishing/sample-9993.eml | phishing | 25 | No DKIM signature; Return-Path differs from From |
| phishing/sample-9998.eml | phishing | 15 | No DKIM signature |
| phishing/sample-9999.eml | phishing | 40 | Reply-To differs from From; No DKIM signature |

## Most common red flags in phishing emails

| Finding | Emails |
|---|---|
| No DKIM signature | 349 of 997 |
| SPF failed | 271 of 997 |
| Reply-To differs from From | 208 of 997 |
| Return-Path differs from From | 118 of 997 |
| DKIM failed | 109 of 997 |
| Deceptive link in the body | 66 of 997 |
| Suspicious links in the body | 64 of 997 |
| Missing From address | 41 of 997 |
| DMARC failed | 39 of 997 |
| SPF soft-fail | 24 of 997 |
| Pressure / urgency language | 21 of 997 |
| Deceptive links in the body | 21 of 997 |
