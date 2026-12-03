# Evaluation dataset

Put emails you have already classified here, then run `python evaluate.py`.

```
dataset/
  phishing/      known phishing / spoofed emails (.eml or .txt)
  legitimate/    known genuine emails (.eml or .txt)
```

The three sample emails are included so the script runs straight away.

**Getting emails**
- Gmail: open an email → ⋮ → *Download message* saves an `.eml` file. Use your Spam folder for phishing
  and normal mail (bank alerts, university, receipts, newsletters) for legitimate.
- Real phishing collection: **Phishing Pot** (12,800+ real phishing emails, CC BY-NC 4.0):
  `git clone --depth 1 https://github.com/rf-peixoto/phishing_pot` (about 2.5 GB), then copy some files
  from `phishing_pot/email/` into `dataset/phishing/`.

⚠️ Real phishing emails can contain live malicious links and attachments. The analyser only reads
them as data, but **never open these files in an email client or click their links.**
