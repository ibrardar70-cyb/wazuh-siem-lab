# Wazuh SIEM Monitoring and Response Lab

Hands-on SIEM lab built in VMware Workstation with **Wazuh 4.14.11**: threat-intelligence enrichment, Windows endpoint monitoring (Sysmon and PowerShell), and automatic blocking of SSH and RDP brute-force attacks with Active Response.

**Author:** Muhammad Ibrar | [LinkedIn](https://linkedin.com/in/ibrar-dar-46753a330) | [Medium](https://medium.com/@ibrardar70)
**Full write-up:** [Building a Wazuh SIEM Lab (Medium article)](ADD_YOUR_MEDIUM_ARTICLE_LINK_HERE)

> Everything was done in an isolated, self-owned lab. Do not run these attacks against systems you do not own or have permission to test.

## Lab environment

| VM | Role |
|---|---|
| Wazuh server (Amazon Linux 2023, Wazuh 4.14.11) | Manager + Indexer + Dashboard (all-in-one) |
| Windows 11 | Wazuh agent, Sysmon, PowerShell logging, RDP victim |
| Kali Linux (victim) | Wazuh agent, SSH server |
| Kali Linux (attacker) | Hydra |

## Tasks

### 1. AbuseIPDB threat intelligence
Looks up the source IP of SSH/RDP failure alerts on AbuseIPDB and raises a linked alert (rule `100200`) with the abuse-confidence score.
Lab IPs are private, so a simulated sshd log with a public IP was used. Wazuh and the AbuseIPDB website both showed 15% and 2 reports for the test IP.

- Config: [`configs/manager-ossec-integration.xml`](configs/manager-ossec-integration.xml)
- Script: [`scripts/custom-abuseipdb.py`](scripts/custom-abuseipdb.py)
- Rule: [`configs/local_rules.xml`](configs/local_rules.xml)

![AbuseIPDB alert](screenshots/02-abuseipdb-alert-score.png)

### 2. Sysmon process-creation monitoring
Sysmon Event ID 1 is forwarded to Wazuh and matched by custom rule `100150`.

![Sysmon alerts](screenshots/03-sysmon-rule-100150.png)

### 3. PowerShell Script Block Logging
Script Block Logging is enabled and Event ID 4104 is forwarded.
Custom rule `100151` was **verified with `wazuh-logtest`**. Live PowerShell activity was caught by Wazuh's **built-in rule 91816** (MITRE T1082); no live `100151` alert appeared during testing.

![wazuh-logtest](screenshots/04-logtest-rule-100151.png)

### 4. SSH and RDP brute-force detection with Active Response
- **SSH:** Hydra against the Kali victim triggered rule `5763` (level 10). `firewall-drop` blocked the attacker and removed the block exactly 180 seconds later.
- **RDP:** Hydra against Windows 11 produced alerts for rules `60122` / `60204`, and the `netsh` active response ran and ended after the 180 s timeout.
- Config: [`configs/manager-active-response.xml`](configs/manager-active-response.xml)

![SSH alert](screenshots/05-ssh-rule-5763.png)
![firewall-drop add and delete](screenshots/06-firewall-drop-add-delete.png)
![RDP alerts](screenshots/07-rdp-rules-60122-60204.png)

## Problems faced and fixes

| Problem | Fix |
|---|---|
| Rule ID 100100 already in use, manager failed to restart | Renamed the rule to 100150 |
| Custom command named `netsh` clashed with a default command | Renamed it to `netsh-rdp-block` |
| Config block pasted above `<ossec_config>`, manager failed to start | Moved it inside `<ossec_config>` |
| First Hydra run (7 passwords) raised no alert | Rule 5763 is frequency-based; a 12-password run triggered it |
| Hydra RDP: "freerdp: connection failed" | Ran single-threaded and verbose (`-t 1 -V`) |
| Dashboard: "No API available to connect" | Restarted `wazuh-dashboard` |
| Windows 10 VM stuck in Automatic Repair | Used the Windows 11 agent instead |

## Repository layout

```
configs/      Wazuh and agent configuration snippets, custom rules, PowerShell setup
scripts/      custom-abuseipdb.py integration script
screenshots/  Evidence from the lab
```

## Security note
The AbuseIPDB API key is **not** included. Replace `YOUR_API_KEY` with your own key.
