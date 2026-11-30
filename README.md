# SIEM Threat Hunting

Threat hunts run in a self-built Splunk home lab against public security datasets. Each hunt starts without a question list: the data is inventoried, swept for anomalies, and leads are triaged and grouped into cases. Findings are labelled as **observed**, **inferred** or **open**, and confirmed findings are turned into detection rules.

## Hunts

| # | Hunt | Dataset | Data sources | Outcome |
|---|---|---|---|---|
| 1 | [Frothly intrusion](./botsv3-frothly-intrusion/) | Splunk BOTS v3 | Sysmon, Windows logs, Azure AD, O365, SMTP, osquery, network flows | Compromised O365 account → internal phishing → PowerShell Empire on 3 laptops → UAC bypass and persistence → Struts 2 exploit and root backdoor on a Linux server |

## Lab environment

| Component | Detail |
|---|---|
| SIEM | Splunk Enterprise 10.4.0 on an Ubuntu Server VM, searched from Kali Linux over a host-only network (VMware Workstation; see [cybersecurity-home-lab](https://github.com/praise111/cybersecurity-home-lab)) |
| Add-ons | CIM, Microsoft Windows, Sysmon, AWS, Microsoft Office 365, Splunk Stream, URL Toolbox |

## Each hunt folder contains

- **`README.md`**: the hunt report (setup, data inventory, method, leads, cases, IOCs, ATT&CK mapping, detections, open questions, lessons learned)
- **`queries/`**: the SPL used during the hunt
- **`detections/`**: detection rules in SPL and Sigma
- **`images/`**: screenshots
- **`data-inventory/`**: sourcetype and host exports
