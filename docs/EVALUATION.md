# Evaluation: how well does the analyser detect phishing?

## Method

1. **Test data.** 1,000 emails chosen at random (fixed seed, so the run can be repeated) from
   **Phishing Pot**, a public collection of 12,864 real phishing emails captured by honeypots.
   Credit: Phishing Pot, https://github.com/rf-peixoto/phishing_pot (licence CC BY-NC 4.0).
2. **Tool.** `evaluate.py` runs the analyser over every email in offline mode (no IP or DNS lookups),
   so results are repeatable and don't depend on network conditions.
3. **Measures.** Detection rate (recall): the share of phishing emails scoring at or above a threshold.
   Results are reported for thresholds 20 ("Suspicious" in the app) up to 70.
4. **Iteration.** Run 1 measured the first version. The misses were studied, bugs fixed and rules
   added, and Run 2 measured the improved version on the **same** emails.

## Results

| Version | Crashes | Flagged ≥ 20 (Suspicious or worse) | Scored ≥ 50 (Likely phishing) | Average score |
|---|---|---|---|---|
| Run 1: baseline | 3 (997 analysed) | 69.9% | 15.2% | 29.1 |
| Run 2: after fixes | 0 (1,000 analysed) | **77.7%** | **31.7%** | 36.2 |

Full tables: [`eval-run1-baseline.md`](eval-run1-baseline.md), [`eval-run2-improved.md`](eval-run2-improved.md),
and per-email scores in [`eval-run2-improved.csv`](eval-run2-improved.csv).

## What the first run revealed, and what changed

| Problem found in real data | Fix |
|---|---|
| 3 emails crashed the tool: some dates had no time zone and couldn't be compared with others | Dates without a time zone are treated as UTC |
| Real senders write `Bank check phishing@pot <x@y.com>`; the `@` in the display name broke Python's address parser, so 41 emails showed "Missing From address" | New parser that trusts the address inside the final `<...>` |
| Encoded subjects (`=?utf-8?q?...?=`) were not decoded, so pressure words in subjects were missed | RFC 2047 decoding of subjects and display names |
| 25% of emails came from free Microsoft 365 trial domains (`*.onmicrosoft.com`) | New rule: "Sent from a free Microsoft 365 trial domain" (+10) |
| Display names claimed to be brands, e.g. "Facebook" from an unrelated domain | New rule: "Brand name in display name" (+20) |
| Phishing pages hosted on free services (Firebase, IPFS, Glitch, Netlify, etc.) | New link check for abused hosting services |
| Scam lures ("free spins", "claim", "withdraw", "crypto") were not recognised | Lure phrases added to the pressure-language check |

## Run 3: non-English pressure phrases

Portuguese, Spanish, French and German phrases were added, matching now ignores accents and line
breaks, and HTML entities such as `&eacute;` are decoded. Same 1,000 emails, offline mode.

| Version | Flagged ≥ 20 | Scored ≥ 50 | Average score |
|---|---|---|---|
| Run 2 | 77.7% | 31.7% | 36.2 |
| Run 3 | **78.0%** | **32.4%** | 36.6 |

42 emails scored higher and none scored lower; 3 moved up to *Suspicious* or worse and 7 to
*Likely phishing*. The gain is small. The effect on false positives has not been measured.
The per-email files linked above are from Run 2.

## Limitations (important for the report)

- **False positives are not measured yet.** Phishing Pot only contains phishing, so this evaluation
  shows detection rate but not how often genuine emails are wrongly flagged. Measure that with real
  legitimate emails (see below) before choosing the final threshold.
- **Spam from the scammer's own domain.** Many emails in the collection are casino/crypto spam sent from
  domains the scammer controls, which pass SPF, DKIM and DMARC. Header checks can't catch these; only
  content checks can, and those are rule-based, not machine learning.
- **Language.** Pressure-word checks cover English, Portuguese, Spanish, French and German only, and a
  fixed phrase list misses rewording.
- **Anonymisation.** Phishing Pot replaces victim addresses with `phishing@pot`, which slightly changes headers.
- **Offline mode.** IP reputation and live DNS checks were off. In online mode some scores would be higher.

## How to measure false positives (do this next)

1. Download 50–100 genuine emails from your own inbox (Gmail: open email → ⋮ → *Download message*):
   bank alerts, university mail, newsletters, receipts, personal mail.
2. Put them in `dataset/legitimate/`, and put real phishing (your spam folder, or Phishing Pot) in `dataset/phishing/`.
3. Run `python evaluate.py`. The report now includes the false positive rate and a full confusion matrix.
4. Choose the threshold from the "Effect of the threshold" table that best balances detection and false alarms.
