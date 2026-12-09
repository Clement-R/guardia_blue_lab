#!/usr/bin/env python3
import csv, os

HEADER = ["Order","Technique","Tactic","Phase","TestGuid","Name","NameHint","Notes","Host","Source","PredictedHost","PredictedNetwork"]

medusa = [
 [5,"T1059.001","Execution","Obfuscated loader","86a43bad-12e3-4e85-b97c-4d5cf25b95c3","Encoded PowerShell command","base64","Medusa uses command obfuscation (T1027.010); run on the ws01 foothold","ws01","ART; Unit 42 / CISA AA25-071A","4688 (powershell.exe, full command line), 4104 script block, Sysmon 1; PowerShell rule","none (local)"],
 [30,"T1046","Discovery","Network scan","209598b1-6050-47f6-ab65-4bbc2f350983","Port scan of the lab subnet (PowerShell TCP sweep)","","Medusa T1046 Network Service Discovery; custom no-install PowerShell TCP sweep from ws01 (nmap will not install over SSH)","ws01","custom:custom-atomics/T1046/T1046.yaml; CISA AA25-071A","4688/4104 (powershell), Sysmon 3 (many outbound connections)","Zeek conn: burst of short connections from .30, many S0/REJ across ports; Suricata scan signature"],
 [65,"T1569.002","Collection","Staging for exfil","1d191a5d-9fb1-4668-91c9-a30f23ed782a","Robocopy data from the DC share","robocopy","Medusa uses Robocopy to copy data (MITRE G1051); authenticates as the domain account (T1078); likely custom","ws01 -> dc01","custom:custom-atomics/T1569.002/T1569.002.yaml; MITRE G1051","dc01: 5145 (files read), 4624; ws01: 4688 (robocopy.exe)","Zeek smb_files + files; conn .30 -> .20:445"],
 [55,"T1003.001","Credential Access","Credential theft","","LSASS memory dump","lsass","PREVENTED by RunAsPPL (D7); keep the step, expect failure","ws01","ART","Sysmon 10 (LSASS access) denied; 4688 (tool); dump fails","none (local)"],
 ["","T1078","Valid Accounts","(cross-cutting)","","Valid domain account use","","Not a standalone test: represented by the domain authentication in RDP (60), remote WMI (34), domain-account creation (41), group query (33) and NTDS (70) - 4624/4672 on dc01","-","MITRE G1051 (PsExec with valid creds)","dc01: 4624/4672 across the authenticated steps","(see the steps it underlies)"],
 [20,"T1047","Execution","WMI recon (local)","","WMI reconnaissance of users","WMI Reconnaissance Users","Medusa used WMI to query system info; also processes/software via WMI","ws01","ART; Unit 42 / CISA AA25-071A","4688 (wmic/powershell), Sysmon 1","none (local)"],
 [34,"T1047","Execution","WMI recon (remote)","","Remote WMI query against the DC","WMI Reconnaissance List Remote Services","Remote WMI to dc01; authenticates as the domain account (T1078)","ws01 -> dc01","ART; Unit 42 / CISA AA25-071A","dc01: 4624; ws01: 4688, Sysmon 1","Zeek dce_rpc to .20 (WMI over DCOM/RPC); conn .30 -> .20:135 + dynamic port"],
 [8,"T1059.003","Execution","Execution","","Run commands via cmd.exe","Command Prompt","Medusa runs scripts/commands via the Windows command shell","ws01","ART; Unit 42 / CISA","4688 (cmd.exe, command line), Sysmon 1","none (local)"],
 ["","T1072","Execution","Deploy via mgmt tool","","Software deployment tool abuse","","Medusa abuses deployment tools to push payloads; limited in-lab - documentation/custom","ws01 -> dc01","MITRE G1051","4688; remote exec traces on target","Zeek conn host-to-host (deployment channel) if run"],
 [10,"T1106","Execution","Execution via API","99be2089-c52d-4a4a-b5c3-261ee42c8b62","Execution through a native API call","Native API","Medusa executes via the native API; stealthier than cmd/ps","ws01","ART","Sysmon 1 (process create), 4688","none (local)"],
 ["","T1559.001","Execution","COM execution","","Execute via Component Object Model","Component Object Model","Medusa uses COM for inter-process execution; no Windows ART atomic installed - documentation only","ws01","ART","Sysmon 1, 4688","none (local)"],
 [40,"T1112","Persistence","Registry persistence","","Registry run key / config change","Modify Registry","Medusa modifies the registry (persistence/config)","ws01","ART","4688 (reg.exe), Sysmon 13 (registry), 4657 if audited","none (local)"],
 [41,"T1136.002","Persistence","Create domain account","","Create a domain account on the DC","Create a new Domain Account","Medusa creates accounts for persistence; a domain user - produces 4720 on dc01 (ties to A9)","ws01 -> dc01","ART","dc01: 4720 (user created), 4624; ws01: 4688 (net.exe)","Zeek dce_rpc .30 -> .20 (SAMR)"],
 ["","T1505.003","Persistence","(not applicable)","","Web shell","","Not applicable: no web server in the lab. Documentation row","-","ART","-","-"],
 [42,"T1543.003","Persistence","Service persistence","","Create a malicious Windows service","service","Medusa creates a Windows service (persistence + SYSTEM)","ws01","ART","4688 (sc.exe), 7045 (service installed), Sysmon 1","none (local)"],
 [44,"T1548.002","Privilege Escalation","UAC bypass","","Bypass User Account Control","Bypass UAC","Medusa bypasses UAC to elevate","ws01","ART","4688, Sysmon 1 (fodhelper/eventvwr pattern)","none (local)"],
 ["","T1027.002","Stealth","Payload packing","","Packed payload","","Medusa packs payloads; folded into the loader - documentation row","ws01","MITRE G1051","Sysmon 1 (image load/entropy)","none (local)"],
 ["","T1027.010","Stealth","Command obfuscation","","Obfuscated command","obfuscat","Folded into the base64 loader (Order 5); 4104 shows the deobfuscated text","ws01","ART; MITRE G1051","4104 script block (deobfuscated)","none (local)"],
 [85,"T1070.003","Stealth","Cleanup","","Clear PowerShell/cmd history","Clear","Late cleanup; our transcription GPO already captured the session","ws01","ART","4688; transcription already logged","none (local)"],
 [88,"T1070.004","Stealth","Cleanup","9dee89bd-9a98-4c4f-9e2d-4256690b0e72","Delete tools and artefacts","File Deletion","Late cleanup","ws01","ART","4688 (del/sdelete), Sysmon 23 (file delete)","none (local)"],
 ["","T1218.014","Stealth","Proxy execution","","Proxy execution via MMC","MMC","Medusa uses MMC for proxy execution; no Windows ART atomic installed - documentation only","ws01","ART","4688 (mmc.exe), Sysmon 1","none (local)"],
 [51,"T1564.003","Stealth","Hide execution","","Run with a hidden window","hidden window","Medusa hides windows (-WindowStyle Hidden)","ws01","ART","4688/4104 (WindowStyle Hidden), Sysmon 1","none (local)"],
 ["","T1553.002","Defense Impairment","Trust abuse","","Abuse code signing","","Medusa signs tooling to evade trust controls; limited/documentation","ws01","MITRE G1051","Sysmon 1 (signature fields)","none (local)"],
 [46,"T1685","Defense Impairment","Disable defenses","","Tamper with AV/EDR","Disable","Medusa disables defensive tools","ws01","ART; CISA AA25-071A","4688, Sysmon 1; Defender tamper events","none (local)"],
 [47,"T1686","Defense Impairment","Disable firewall","","Disable Windows Firewall","firewall","Medusa disables the host firewall","ws01","ART","4688 (netsh advfirewall), 4950/4954","none (local)"],
 ["","T1690","Defense Impairment","Blind logging","","Disable PowerShell history/transcription","","Medusa prevents command-history logging early; our GPO transcription still captures before the disable","ws01","MITRE G1051","4688; GPO logging captured prior","none (local)"],
 [70,"T1003.003","Credential Access","Domain cred theft","","Dump NTDS.dit from the DC (ntdsutil)","NTDSUtil","Medusa steals NTDS.dit; ntdsutil ifm makes its own shadow copy - self-contained, no VSS prereq","dc01","ART","dc01: 4688 (ntdsutil/vssadmin), 8222 (shadow copy), 4662","none (local on DC)"],
 [22,"T1016","Discovery","Host recon","","ipconfig / route / arp","System Network Configuration","Local network configuration discovery","ws01","ART","4688 (ipconfig.exe), Sysmon 1","none (local)"],
 [31,"T1018","Discovery","Domain recon","","net view / host enumeration","Remote System Discovery","Enumerate domain hosts from ws01","ws01","ART","4688 (net view / nltest)","Zeek conn to multiple hosts; DNS/NBNS lookups"],
 [23,"T1033","Discovery","Host recon","","whoami","System Owner","Current user / owner discovery","ws01","ART","4688 (whoami.exe)","none (local)"],
 [24,"T1057","Discovery","Host recon","","tasklist / Get-Process","Process Discovery","Process enumeration","ws01","ART","4688, Sysmon 1","none (local)"],
 [33,"T1069.002","Discovery","Domain recon","","net group /domain (Domain Admins)","Permission Groups Discovery","Queries the DC for domain group membership; domain account (T1078)","ws01 -> dc01","ART; CISA AA25-071A","dc01: 4624, 4662 (directory read); ws01: 4688 (net.exe)","Zeek dce_rpc/conn .30 -> .20 (LDAP/SAMR)"],
 [21,"T1082","Discovery","Host recon","","System information discovery","System Information","Host enumeration (systeminfo)","ws01","ART","4688 (systeminfo), Sysmon 1","none (local)"],
 [25,"T1083","Discovery","Host recon","","Enumerate files and directories","File and Directory","File/directory enumeration","ws01","ART","4688, Sysmon 1","none (local)"],
 [26,"T1087.001","Discovery","Host recon","","net user (local accounts)","Enumerate all accounts","Local account discovery","ws01","ART","4688 (net.exe)","none (local)"],
 [32,"T1135","Discovery","Domain recon","","net view share enum on the DC","Network Share Discovery","Enumerate shares on the DC","ws01 -> dc01","ART","dc01: 5140; ws01: 4688 (net.exe)","Zeek smb_mapping/conn .30 -> .20:445"],
 [27,"T1518.001","Discovery","Host recon","","Discover AV/EDR","Security Software Discovery","Quiet local discovery","ws01","ART","4688 (reg/wmic query), Sysmon 1","none (local)"],
 [28,"T1652","Discovery","Host recon","","Enumerate loaded drivers","driver","Quiet local discovery","ws01","ART","4688 (driverquery.exe)","none (local)"],
 [60,"T1021.001","Lateral Movement","Pivot to DC","","RDP to the DC with the domain account","rdp","Medusa moves laterally via RDP; domain account (T1078)","ws01 -> dc01","ART; MITRE G1051","dc01: 4624 type 10, 4778; ws01: 4688 (mstsc.exe)","Zeek conn .30 -> .20:3389; rdp.log"],
 [62,"T1570","Lateral Movement","Push tools to DC","78a4d737-d214-4348-9465-7a22fcea8e42","Copy tools to the DC over SMB","","Medusa transfers tools host-to-host (Robocopy/SMB to the DC); custom atomic, lab destination only","ws01 -> dc01","custom:custom-atomics/T1570/T1570.yaml; MITRE G1051 / CISA AA25-071A","dc01: 5145 (file written); ws01: 4688","Zeek smb_files + files .30 -> .20:445 (tool hash)"],
 [14,"T1071.001","Command and Control","C2 channel","d7541c60-240f-440b-a780-a181d9554498","HTTPS C2 beacon","custom beacon","Medusa C2 over web protocols; custom atomic beaconing to a lab listener on an interval (RoE benign)","ws01","custom:custom-atomics/T1071.001/T1071.001.yaml; MITRE G1051","4688 (beacon), repeated Sysmon 3 on an interval","Zeek conn: repeated connections to the same dest at a fixed interval; http.log consistent UA/URI; ssl.log + JA4"],
 ["","T1090.003","Command and Control","(not run)","","Multi-hop proxy","","Hard to emulate faithfully in a flat lab; documentation row - not run","-","MITRE G1051","-","n/a (not run)"],
 [16,"T1105","Command and Control","Tool download","42dc4460-9aa6-45d3-b1a6-3955d34e1fe8","Download a tool over the C2 channel","Ingress Tool Transfer","Pulls tools in (certutil/BITS/PowerShell) from the lab host","ws01","ART","4688 (certutil/powershell), Sysmon 1; file created","Zeek http.log GET + files.log (downloaded hash)"],
 ["","T1219","Command and Control","Remote access","","Legitimate RMM tool","","Medusa uses remote-access/RMM tools; a real RMM egresses to a vendor cloud (outside RoE), so documentation only - not run","ws01","MITRE G1051","4688 (RMM binary), Sysmon 1","Zeek conn/ssl to the RMM endpoint; distinctive JA4"],
 ["","T1573.002","Command and Control","C2 encryption","","TLS-encrypted C2","","Same channel as the beacon (Order 14) - TLS; documentation row","ws01","MITRE G1051","-","Zeek ssl.log + JA4 on the C2 connection"],
 [80,"T1567.002","Exfiltration","Data exfiltration","e7b1e9e5-d5b0-49af-95a6-67ce8e9f4463","Exfil to cloud storage (Rclone-style)","custom exfil","Medusa exfil via Rclone to cloud storage; custom atomic to a lab-owned endpoint (RoE benign)","ws01","custom:custom-atomics/T1567.002/T1567.002.yaml; MITRE G1051 (Rclone S1040)","4688 (rclone), Sysmon 1","Zeek conn/ssl large upload to the lab endpoint; bytes_orig >> bytes_resp; JA4"],
]

apt5 = [
 [20,"T1057","Discovery","Host recon","","Process discovery (tasklist)","tasklist","APT5 T1057; quiet local enumeration","ws01","ART; Mandiant APT5 report","4688 (tasklist.exe / Get-Process)","none (local)"],
 [52,"T1003.002","Credential Access","Credential theft","","Dump the SAM hive","sam","APT5 T1003.002; SAM gives LOCAL accounts only (not domain); not blocked by RunAsPPL","ws01","ART","4688 (reg.exe save), Sysmon 1; 4657 registry if audited","none (local)"],
 [50,"T1021.001","Lateral Movement","Pivot to DC","","RDP to the DC with the domain account","rdp","APT5 T1021.001 + Valid Accounts T1078.002; uses exercise-provided domain creds (assumed breach)","ws01","ART; Mandiant APT5","dc01: 4624 type 10, 4778/4779; ws01: 4688 (mstsc.exe)","Zeek conn .30 -> .20:3389; rdp.log if present; kerberos.log TGS for the DC (domain logon)"],
 [14,"T1071.001","Command and Control","C2 beacon","739be986-4057-4445-a6fa-29036dd81918","Repeated HTTP beacon to a lab listener","custom beacon","APT5 C2 gap: page lists only Multi-hop Proxy. CUSTOM atomic, automated repeated web callbacks to a lab-owned host. Benign destination (RoE)","ws01","custom:custom-atomics/T1071.001/T1071.001.yaml; cite PcShare/gh0st C2","4688 (beacon process), Sysmon 1 + repeated Sysmon 3 on an interval","Zeek conn: repeated connections to the same dest at a fixed interval; http.log consistent user-agent/URI; beaconing pattern"],
 [75,"T1041","Exfiltration","Data theft","4a144e71-1d32-4c2d-9451-6f1c56af4e85","Archive then HTTP upload to a lab host","custom exfil","APT5 exfil gap (none documented): CUSTOM atomic. Stage with T1560.001, then upload over the C2 channel. Lab-owned destination only (RoE)","ws01","custom:custom-atomics/T1041/T1041.yaml; exfil channel is assumed","4688 (archive + upload tool), Sysmon 1/3","Zeek http.log POST, large request body to the lab host; conn volume .30 -> dest; files.log"],
 ["","T1078.002","Valid Accounts","Domain auth","","Authenticate with the domain account","","Assumed breach: operator holds a domain account's creds. Each use authenticates to the DC - Kerberos on the wire. Underlies RDP (50), group change (30)","ws01 -> dc01","Mandiant APT5; exercise-provided creds","dc01: 4768/4769 (Kerberos), 4624/4672","Zeek kerberos.log: AS-REQ/TGS-REQ .30 -> .20:88"],
 [8,"T1059.003","Execution","Execution","","Run commands via cmd.exe","Command Prompt","APT5 uses the Windows command shell","ws01","ART; Mandiant APT5","4688 (cmd.exe), Sysmon 1","none (local)"],
 [30,"T1098.007","Persistence","Account manipulation","4cd7460d-a06f-42e8-93e5-313035bf78be","Add account to a privileged group","group","APT5 adds an account to a privileged group; custom atomic (net group /domain), needs domain creds in the ws01 session; DC 4728/4732","ws01 -> dc01","custom:custom-atomics/T1098.007/T1098.007.yaml; Mandiant APT5","dc01: 4728/4732 (group member added), 4624; ws01: 4688 (net.exe)","Zeek dce_rpc .30 -> .20 (SAMR) for a domain group"],
 [31,"T1136.001","Persistence","Create local account","6657864e-0323-4206-9344-ac9cd7265a4f","Create a local account","Create a new local user","APT5 creates a local account for persistence","ws01","ART","ws01: 4720 (local), 4688 (net.exe)","none (local)"],
 ["","T1505.003","Persistence","(not applicable)","","Web shell","","Not applicable: no web server in the lab. Documentation row","-","ART","-","-"],
 [34,"T1554","Persistence","Trojanized binary","fdd14829-ee89-451e-b877-4b6967985a72","Drop a trojanized helper that calls back","","APT5 compromises host software binaries; custom atomic drops a benign helper on ws01 that beacons once to a lab host (RoE benign)","ws01","custom:custom-atomics/T1554/T1554.yaml; Mandiant APT5","Sysmon 1/11 (file create), 4688; outbound callback","Zeek conn/http .30 -> 10.77.77.40 callback from the dropped helper"],
 ["","T1078.002","Persistence","(folded)","","Valid Accounts (folded)","","Folded into Order 10 - same valid-account use, counts once","-","Mandiant APT5","-","-"],
 [40,"T1055","Privilege Escalation","Process injection","69534efc-d5f5-4550-89e6-12c6457b9edd","Inject into a process","CreateRemoteThread","APT5 injects into a process; remote CreateRemoteThread (Go) atomic, binary fetched via -GetPrereqs","ws01","ART","Sysmon 8 (CreateRemoteThread) / 10 (process access), 4688","none (local)"],
 ["","T1098.007","Privilege Escalation","(folded)","","Account manipulation (folded)","","Folded into Order 30 - counts once","-","ART","-","-"],
 ["","T1078.002","Privilege Escalation","(folded)","","Valid Accounts (folded)","","Folded into Order 10 - counts once","-","Mandiant APT5","-","-"],
 [44,"T1036.005","Stealth","Masquerade","","Rename tool to a legit name/location","Masquerading","APT5 matches legitimate resource names/locations","ws01","ART","Sysmon 1 (image path vs name), 4688","none (local)"],
 ["","T1055","Stealth","(folded)","","Process injection (folded)","","Folded into Order 40 - counts once","-","ART","-","-"],
 ["","T1070","Stealth","Cleanup","","Indicator removal (parent)","","Parent technique; covered by the sub-techniques below (Order 85-87)","ws01","ART","(see sub-techniques)","none (local)"],
 [85,"T1070.003","Stealth","Cleanup","","Clear command history","Clear","APT5 clears command history; our transcription GPO already captured it","ws01","ART","4688; transcription already logged","none (local)"],
 [86,"T1070.004","Stealth","Cleanup","9dee89bd-9a98-4c4f-9e2d-4256690b0e72","Delete tools and artefacts","File Deletion","APT5 deletes files","ws01","ART","4688 (del), Sysmon 23 (file delete)","none (local)"],
 [87,"T1070.006","Stealth","Cleanup","","Timestomp artefacts","Timestomp","APT5 timestomps to hide file times","ws01","ART","Sysmon 2 (file creation time changed)","none (local)"],
 ["","T1078.002","Stealth","(folded)","","Valid Accounts (folded)","","Folded into Order 10 - counts once","-","Mandiant APT5","-","-"],
 [46,"T1685","Defense Impairment","Disable defenses","","Tamper with AV/EDR","Disable","APT5 disables defensive tools","ws01","ART; Mandiant APT5","4688, Sysmon 1; Defender tamper","none (local)"],
 [55,"T1056.001","Credential Access","Keylogging","d9b633ca-8efb-45e6-b838-70f595c6ae26","Keylogger","keylogger","APT5 captures keystrokes (espionage hallmark); also feeds Collection staging","ws01","ART; Mandiant APT5","Sysmon 1 (keylogger proc), 4688; file of captured keys","none (local)"],
 [22,"T1049","Discovery","Host recon","","netstat (network connections)","System Network Connections","APT5 enumerates active network connections","ws01","ART","4688 (netstat.exe)","none (local)"],
 [24,"T1083","Discovery","Host recon","","Enumerate files and directories","File and Directory","APT5 file/directory discovery","ws01","ART","4688, Sysmon 1","none (local)"],
 [26,"T1654","Discovery","Host recon","fef0ace1-3550-4bf1-a075-9fea55a778dd","Enumerate event logs","Log Enumeration","APT5 reads event logs (wevtutil / Get-WinEvent)","ws01","ART","4688 (wevtutil / Get-WinEvent)","none (local)"],
 ["","T1056.001","Collection","(folded)","","Keylogging (folded)","","Folded into Order 55 - same keylogger, counts once (cred access + collection)","-","ART","-","-"],
 [66,"T1074.001","Collection","Staging (on the DC)","","Stage stolen data on the DC","Stage","APT5 stages collected data before exfil; runs on dc01 after the RDP pivot","dc01","ART","Sysmon 11 (file create in staging dir), 4688","none (local)"],
 [68,"T1560.001","Collection","Archive (on the DC)","2a7bc405-9555-4f49-ace2-b2ae2941d629","Archive collected data (makecab)","Makecab","APT5 archives the DC's documents before exfil; makecab (built-in LOLBIN, no install), runs on dc01 after the pivot","dc01","ART; Mandiant APT5","4688 (7z/rar/tar), Sysmon 11 (archive file)","none (local)"],
]

def sort_key(r):
    o = r[0]
    return (1, 0) if o == "" else (0, int(o))

def write_plan(rows, path):
    rows = sorted(rows, key=sort_key)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(HEADER)
        for r in rows:
            w.writerow(r)
    live = [r for r in rows if r[0] != ""]
    return len(rows), len(live)

os.makedirs("/mnt/user-data/outputs", exist_ok=True)
for name, data in [("medusa-plan.csv", medusa), ("apt5-plan.csv", apt5)]:
    total, live = write_plan(data, f"/mnt/user-data/outputs/{name}")
    print(f"{name}: {total} rows, {live} with an Order")
