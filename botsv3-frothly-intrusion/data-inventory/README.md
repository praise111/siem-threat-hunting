# Data inventory exports

Full CSV exports from Splunk (Export → CSV, results: Unlimited):

| File | Search |
|---|---|
| `sourcetypes.csv` | `\| tstats count where index=botsv3 by sourcetype \| sort - count` |
| `hosts.csv` | `\| tstats count where index=botsv3 by host, sourcetype \| stats sum(count) as events, dc(sourcetype) as sourcetype_count, values(sourcetype) as sourcetypes by host \| sort - events` |

Summary: 1,944,092 events, 107 sourcetypes, 30 hosts. 1,944,091 events on 2018-08-20; one event on 2019-09-19.
