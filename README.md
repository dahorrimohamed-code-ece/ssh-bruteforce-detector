# ssh-bruteforce-detector

A blue-team script that reads Linux `sshd` logs and reports attacks on SSH accounts. Python standard library only.

*Analyse des journaux SSH : force brute, password spraying et connexion réussie après des échecs.*

| Alert | Rule (defaults) | MITRE ATT&CK |
|---|---|---|
| `brute_force` | 5 failures from one IP within 5 minutes | T1110.001 |
| `password_spraying` | 4 different accounts from one IP within 5 minutes | T1110.003 |
| `login_after_failures` | successful login after 5 or more recent failures | T1078 |

## Demo

![Animated terminal demo](docs/demo.gif)

The sample log contains three stories.

1. `192.0.2.10` is a normal administrator with a single typo: **no alert**.
2. `198.51.100.7` fails five times on `root` (**brute force**), then logs in (**critical**: the password was probably guessed).
3. `203.0.113.9` tries several different accounts (**password spraying**).

In a real incident, the critical alert comes first: disable or reset the account, block the address, and review what the session did.

<details><summary>Still image of the full output</summary>

![Program output](docs/output.png)

</details>

## How it works

```mermaid
flowchart LR
  A[sshd log lines] --> B[Extract time, result, user, source IP]
  B --> C[Sliding 5-minute window per IP]
  C --> D[Many failures: brute force]
  C --> E[Many users: password spraying]
  C --> F[Success after failures: possible compromise]
```

## Use

```bash
python3 detect.py sample_auth.log
journalctl -u ssh -o short-iso-precise | python3 detect.py -
python3 -m unittest -v
```

Exit code: `0` no alerts, `1` alerts, `2` unreadable input.

The usernames in a log are chosen by the attacker, so the parser takes the source address from the *end* of the line. A test covers a username that tries to fake it.

## Limits

- Counts per source IP: an attack spread across many addresses is not detected.
- Classic syslog timestamps have no year; use `--year` for old logs.
- One alert of each type per IP and run.
- It detects but does not block. Use a tool such as fail2ban and key-only authentication for protection.

The sample log is synthetic and uses documentation IP ranges.
