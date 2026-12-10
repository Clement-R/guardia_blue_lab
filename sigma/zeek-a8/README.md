# A8 — Sigma rules for Zeek (Report 1, section 7, A8)

Source rules from the SigmaHQ release r2026-07-01, unchanged:

| File | Rule | ATT&CK | Result in the lab |
|---|---|---|---|
| zeek_dns_torproxy.yml | DNS TOR Proxies | T1048 | Fired: lookup of a8-test.onion.ws from dc01 at 15:29:07 UTC, 2 alerts at 15:33:12 UTC (8 Dec) |
| zeek_dce_rpc_smb_spoolss_named_pipe.yml | SMB Spoolss Named Pipe Usage | T1021.002 | Cannot fire here: no Print Spooler on the DC, clients reach spoolers over RPC/TCP, ws01 refuses inbound SMB |
| zeek_susp_kerberos_rc4.yml | Kerberos RC4 ticket encryption | T1558.003 | Silent, true negative: every Kerberos ticket during both kill chains was AES256 |

## Conversion (siem VM, sigma-cli 3.1.0, pySigma 1.5.1, backend elasticsearch 2.1.1)

```
sigma convert -t lucene -p ecs_zeek_beats -f siem_rule_ndjson \
  zeek_susp_kerberos_rc4.yml zeek_dce_rpc_smb_spoolss_named_pipe.yml zeek_dns_torproxy.yml
```

## Fixes made before import

- The pipeline wrote three field names with a literal asterisk (`zeek.*.cipher`, `zeek.*.service`, `zeek.*.path`). They were changed to `zeek.kerberos.cipher`, `zeek.kerberos.service` and `zeek.smb_files.path`, or the rules would never match.
- Index set to `logs-zeek.*`; tag `sigma-zeek-a8` added.
- Upstream note: the RC4 rule excludes services that start with `$`, while computer accounts end with `$`.

## Converted form

The rules as imported into Elastic, with their final queries, are in `detections/week2-sigma-zeek-a8.ndjson`.
