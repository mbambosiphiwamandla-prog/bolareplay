# BOLAReplay

> **Inspired by the d6 school platform breach (South Africa, November 2026).**
> Attackers registered fake parent accounts and hammered d6's parent portal
> with automated requests, walking away with parents' names, SA ID numbers,
> addresses, phone numbers and fee balances from a platform used by more than
> 2,500 schools. Sources:
> [The National](https://thenational.co.za/news/2026-12-09-d6-data-breach-south-african-parents-and-guardians-urged-to-be-alert-to-scams/),
> [Moneyweb](https://www.moneyweb.co.za/news/south-africa/cyber-criminals-target-schools-in-latest-wave-of-attacks/).
> That attack was not one broken check. It was an **enumeration flood from
> throwaway accounts**. This tool tests exactly that.

## What it does

Existing authorization testers such as [Autorize](https://github.com/PortSwigger/autorize)
(Burp), [AuthMatrix](https://github.com/SecurityInnovation/AuthMatrix),
[authdiff](https://github.com/su6osec/authdiff) and
[AuthProbe](https://github.com/jbarach2012/authprobe) answer the question
*"can user A read user B's record?"* — full credit to them as prior art.

BOLAReplay answers the follow-up the d6 breach raised: ***"how much of the
database can a crowd of freshly registered fake accounts harvest before
anyone notices?"***

Two modes:

1. **`scan`** — five BOLA / API-abuse checks (unauthenticated reads,
   horizontal BOLA, sequential-ID enumeration, sensitive-data exposure,
   missing rate limiting), each mapped to the OWASP API Security Top 10
   and MITRE ATT&CK, with a 0–100 risk score.
2. **`replay`** — *d6-replay mode.* Registers N fake accounts, then
   enumerates object IDs as fast as the API allows and reports the
   headline: *"250 of 250 parent records (100%) reachable in 0.1s using
   5 fake accounts; no rate limiting detected."*

It ships with a **mock school parent portal** (250 synthetic parents with
SA ID numbers, addresses, phones and fee balances — the same data types
taken in the d6 breach) so the whole thing runs safely on localhost. The
mock has a defended mode (`--secure --rate-limit`) so you can show the
before/after: same attack, zero records harvested.

## Quickstart

Python 3.10+. No dependencies, standard library only.

```bash
# One-command demo: mock portal + scan + replay
python3 -m bolareplay demo

# Defended demo: ownership checks + rate limiting on
python3 -m bolareplay demo --secure --rate-limit 30

# Against your own mock portal
python3 -m mockportal.server --port 8000
python3 -m bolareplay scan --base-url http://127.0.0.1:8000 --sarif-out report.sarif
python3 -m bolareplay replay --base-url http://127.0.0.1:8000 \
    --accounts 5 --duration 60 --population 250 --markdown-out report.md

# Run the tests
python3 -m unittest discover -s tests
```

Reports: console text, JSON, Markdown and SARIF.

## Sample output (vulnerable mock portal, real run)

```
RISK SCORE: 100/100

[FAIL] BOLA-002 Horizontal BOLA: one account reads another parent's record (critical)
       Evidence: Attacker account parent-9001 read 3/3 other parents' records
[FAIL] BOLA-003 Sequential object IDs are enumerable (high)
       Evidence: 10/10 sequential IDs (parent-0001 ... parent-0010) returned records
[FAIL] BOLA-005 No rate limiting on object reads (medium)
       Evidence: Burst of 120 reads: 120 succeeded, 0 throttled

D6-REPLAY
  250 of 250 parent records (100.0%) reachable in 0.1s using 5 fake accounts;
  the entire portal was harvested in 0.1s; no rate limiting detected
```

Same attack against the defended mock (`--secure --rate-limit 30`):
**0 of 50 records harvested, every cross-account read blocked (403),
floods throttled (429).**

## Checks

| ID | Check | OWASP | MITRE ATT&CK |
|---|---|---|---|
| BOLA-001 | Object read without authentication | API1:2023 | T1078 Valid Accounts |
| BOLA-002 | Horizontal BOLA | API1:2023 | T1078 Valid Accounts |
| BOLA-003 | Sequential ID enumeration | API1:2023 | T1087 Account Discovery |
| BOLA-004 | Sensitive data in responses | API3:2023 | T1213 Data from Information Repositories |
| BOLA-005 | Missing rate limiting | API4:2023 | T1498 Network Denial of Service |

Sensitive values in findings (ID numbers, phones, addresses) are masked.

## Safety and scope

- Targets must be localhost. Any other host is refused unless you pass
  `--i-have-authorization`. Only test systems you own or are explicitly
  allowed to test.
- All mock data is synthetic. Generated SA ID numbers use 9 as the
  citizenship digit (real IDs use 0 or 1) so they can never be real.

## Project structure

```
bolareplay/     CLI, checks, replay engine, report builders (text/JSON/MD/SARIF)
mockportal/     Mock school parent portal (vulnerable + defended modes)
tests/          32 unittest tests, all in-process against the mock portal
```

---

Learning project by **Siphiwamandla Mbambo** (ISC2 CC), built with AI
assistance. Project 10 of #100ProjectsOfCybersecurity. All data synthetic;
no real systems were touched.
