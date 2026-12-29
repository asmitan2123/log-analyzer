# Log Analyzer

A Python tool that reads Linux SSH login logs and flags signs of an attack. Each finding is linked to a [MITRE ATT&CK](https://attack.mitre.org/) technique, so an analyst knows what to look into first.

It needs only Python 3.8 or newer. There is nothing to install.

## What it detects

| Finding | Rule | Severity | ATT&CK |
|---|---|---|---|
| Possible break-in | A successful login after 5 or more failures from the same IP | High | T1078 Valid Accounts |
| Password spraying | One IP tries 5 or more usernames in 10 minutes | Medium | T1110.003 Password Spraying |
| Brute force | One IP fails 5 or more times in 10 minutes | Medium | T1110 Brute Force |
| Login at unusual hour | A successful login between 00:00 and 05:00 | Low | T1078 Valid Accounts |

## Try it

```
git clone https://github.com/asmitan2123/log-analyzer.git
cd log-analyzer
python log_analyzer.py sample_auth.log --year 2026
```

Output:

```
LOG ANALYSIS REPORT
============================================================
Login attempts: 26   Failed: 22   Successful: 4
Findings: 5

[HIGH] Possible break-in (T1078)
    IP:     203.0.113.45
    Time:   2026-03-10 02:15:10
    Detail: 'admin' logged in after 8 failed attempts

[MEDIUM] Brute force (T1110)
    IP:     203.0.113.45
    Time:   2026-03-10 02:14:00
    Detail: 8 failed logins within 10 minutes

[MEDIUM] Password spraying (T1110.003)
    IP:     198.51.100.7
    Time:   2026-03-10 11:20:05
    Detail: 6 different usernames tried within 10 minutes

[MEDIUM] Brute force (T1110)
    IP:     203.0.113.99
    Time:   2026-03-10 14:40:00
    Detail: 7 failed logins within 10 minutes

[LOW] Login at unusual hour (T1078)
    IP:     203.0.113.45
    Time:   2026-03-10 02:15:10
    Detail: 'admin' logged in at 02:15

```

## Options

| Option | Meaning | Default |
|---|---|---|
| `--year` | Year of the log, because these logs don't store one | This year |
| `--threshold` | Failures or usernames needed for an alert | 5 |
| `--minutes` | Length of the time window | 10 |
| `--output` | Also save the report to a file | Off |

Run the tests with `python -m unittest`.

## Limits

- It reads the traditional OpenSSH log format only.
- It misses slow attacks and attacks spread across many IPs.
- A finding is a lead to investigate, not proof of an attack.

## Sample data

`sample_auth.log` is made up. Its outside IP addresses come from ranges reserved for documentation. Never upload real logs to a public repository.
