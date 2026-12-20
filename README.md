

Multi-Source Enterprise Threat Hunting & SOC Investigation Lab (Splunk BOTSv3)


| Field | Details |
| :--- | :--- |
| **Analyst** | Mohamed Koko |
| **Date** | December 2026 |
| **Role Focus** | Tier 2 SOC Analyst / Threat Hunter |
| **Tools** | Splunk Enterprise (Docker / WSL 2), SPL |
| **Dataset** | Splunk Boss of the SOC v3 (`index=botsv3`) |

## Overview

A hands-on threat hunting investigation using **Splunk BOTSv3**. I pivoted across Windows Security, Sysmon, PowerShell, network (stream), firewall, endpoint protection, and O365 email logs to separate baseline noise from real activity.

The hunt confirmed a multi-stage compromise of two workstations (**FYODOR-L** and **ABUNGST-L**) by PowerShell-based command and control (C2) to a single external server, **45.77.53.176**. It also found a backdoor local admin account (`svcvnc`), registry persistence, and a spoofed IT phishing email. Each finding is documented with IOCs, MITRE ATT&CK mapping, noise filtered, telemetry gaps, and recommended containment.

## Findings Summary

| # | Finding | Host | Confidence |
|---|---|---|---|
| 1 | Local admin account `svcvnc` created and elevated via command line | FYODOR-L | High |
| 2 | PowerShell Empire-style C2 to 45.77.53.176 with registry persistence | FYODOR-L | Confirmed |
| 3 | Spoofed IT phishing email from the C2 IP to 4 users | Mail | High (delivery only) |
| 4 | Separate compromise via browser-spawned PowerShell, 1,070 C2 connections | ABUNGST-L | Confirmed (user level) |
| 5 | Guest logon attempt against a disabled account (4625) | MKRAEUS-L | Low, noted |

## Attack Timeline (2018-08-20)

```mermaid
flowchart LR
    A["09:48 Spoofed IT email to 4 users"] --> C["10:01 FYODOR-L stager, C2 to 45.77.53.176"]
    B["10:00 ABUNGST-L Edge spawns PowerShell, C2 begins"]
    C --> D["10:07 and 10:11 Registry persistence"]
    C --> E["10:08 svcvnc created and made admin"]
    C --> F["10:45 to 10:47 Internal probe, archive modules"]
    D --> G["11:32 Persistence relaunches"]
    G --> H["11:59 Beaconing still active"]
    B --> H
```

| Time | Host | Event |
|---|---|---|
| 09:48 | Mail | Email from `it@frothly.com` (sent from 45.77.53.176), subject "Quarentined email", delivered to fyodor, bstoll, bgist, ghoppy |
| 10:00:54 | ABUNGST-L | `browser_broker.exe` spawns `powershell.exe -noP -sta -w 1 -enc` (stager) |
| 10:01:04 | ABUNGST-L | First outbound C2 connection from `powershell.exe` as `AlBungstein` |
| 10:01:44 | FYODOR-L | Obfuscated stager disables script block logging, bypasses AMSI, downloads payload from `https://45.77.53.176:443` |
| 10:07:06 | FYODOR-L | Payload read from `HKCU:\Software\Microsoft\Windows\Update` and launched hidden |
| 10:08:35 | FYODOR-L | `net localgroup administrators svcvnc /add` (events 4720, 4732, 4688) |
| 10:11:00 | FYODOR-L | Second payload from `HKLM:\Software\Microsoft\Network` (`debug`), SYSTEM-level PowerShell |
| 10:17:35 | FYODOR-L | `System.Windows.Forms` loaded |
| 10:45:03 | FYODOR-L | Failed `wget http://192.168.9.30:8080` (internal probe) |
| 10:47:41 | FYODOR-L | Archive modules loaded (possible data staging) |
| 11:32:13 | FYODOR-L | Registry persistence relaunches |
| 11:59 | Both | Beaconing to 45.77.53.176 still active |

## Recommendations

**Containment (via EDR and network teams)**
1. Isolate FYODOR-L and ABUNGST-L, preserving evidence.
2. Block 45.77.53.176 (all ports) at the firewall and `it@frothly.com` and the sending IP at the mail gateway.
3. Disable `svcvnc` and remove it from local Administrators.
4. Reset credentials and revoke sessions for FyodorMalteskesko and AlBungstein.

---

pulls only successful logon events from the Windows Security log and group events by account and logon type to look at possible lateral movements by investigating accounts with high hosts numbers, Logon_Type 3 (network) or 10 (remote desktop) from unexpected accounts, or rare accounts with only a few logons. 

index=botsv3 sourcetype="wineventlog:security" EventCode=4624
| stats count dc(ComputerName) as hosts by Account_Name, Logon_Type
| sort - count

<img width="3838" height="2157" alt="image" src="https://github.com/user-attachments/assets/5a24f829-d004-4cbf-bd82-b719604dd404" />

finding:

SYSTEM has high count, machine accounts (names ending in $), and service accounts log on constantly just to keep Windows running so this is normal.

---

Check privilege and account changes

index=botsv3 sourcetype="wineventlog:security" (EventCode=4720 OR EventCode=4728 OR EventCode=4732 OR EventCode=4672 OR EventCode=4697)
| stats count by EventCode, ComputerName, Account_Name
| sort EventCode

<img width="3838" height="2157" alt="image" src="https://github.com/user-attachments/assets/afb0747c-1b0e-467a-94ba-7883504e8f31" />

finding: 

4720: a new account svcvnc was created (by FyodorMalteskesko)

confirmed by running:

index=botsv3 sourcetype="wineventlog:security" ComputerName="FYODOR-L.froth.ly" EventCode=4720

and viewing that the creator is FyodorMalteskesko

<img width="3838" height="2157" alt="image" src="https://github.com/user-attachments/assets/f76a32a8-0712-4aea-8eba-51b9de9306d4" />

4728 and 4732: accounts added to groups on the same host

this is suspocious becuase:

1. A service-style name (svcvnc) created by a regular user, not IT.

2. Group membership right after

15 service installs (4697) on BSTOLL-L, probably noisy but worth checking the service names.

next step: check what groups svcvnc was added to:

index=botsv3 sourcetype="wineventlog:security" ComputerName="FYODOR-L.froth.ly" (EventCode=4732 OR EventCode=4728)
| rex field=_raw "(?s)Group:.*?Group Name:\s+(?<group>[^\r\n]+)"
| rex field=_raw "(?s)Member:.*?Security ID:\s+(?<member>[^\r\n]+)"
| table _time EventCode group member

<img width="2299" height="1851" alt="image" src="https://github.com/user-attachments/assets/27e6703d-6639-48fc-ad38-bbb16b8ba978" />

finding:

svcvnc was added to "administrators" with event code 4728 which is global group, which means it was given admin rights in that machine (FYODOR-L), it was also added to users, and a third group "none". This all happened within seconds as shown in the screenshot. 

to distigues these events between an employee's rightful doings vs an attacker's doing, I inventigated the contexts around the events.

1. how does the actor log in
2. does it fit their role
3. what happened before
4. what happened afrer

index=botsv3 "FYODOR-L" (sourcetype="wineventlog:security" OR sourcetype="xmlwineventlog:microsoft-windows-sysmon/operational")
| search svcvnc OR vnc OR EventCode=4624 OR EventCode=4720 OR EventCode=4732 OR EventCode=1
| table _time sourcetype EventCode Account_Name Logon_Type Source_Network_Address Image CommandLine
| sort _time

findings:

command line for 4688 events reads: "C:\Windows\system32\net.exe" localgroup administrators svcvnc /add

second event is "C:\Windows\system32\net1.exe" localgroup administrators svcvnc /add which is the helper process. 

this means that the adding of svcvnc to administrators was done using a command line, not GUI. Normal IT usually add accounts to admin groups through management tools not command lines. This is consistent with attacker tradecraft. 

svcvnc looks like a service account meant to blend in. 

the creation of the user, then the immediate elevation to administrator is suspicious. 

unverified: 

whether Fyodor is authorized to do this, and whether svcvnc was ever used afterward.

<img width="3838" height="2157" alt="image" src="https://github.com/user-attachments/assets/898f4b0e-2540-4454-aee7-7eca289ba28a" />

<img width="3838" height="2139" alt="image" src="https://github.com/user-attachments/assets/c581ec3f-fa34-4405-a15b-aff032aff442" />

<img width="3838" height="2157" alt="image" src="https://github.com/user-attachments/assets/1381958a-a9ae-44cd-afb8-586622da2018" />

---

Code (FYODOR-L close-out)

index=botsv3 svcvnc
| stats count by host, sourcetype, EventCode

checks whether svcvnc appears anywhere beyond the 10:08 creation events (logins, VNC activity, network use).

findings:

Suspicious local admin account (FYODOR-L, 2018-08-20 10:08:35)
User FyodorMalteskesko created svcvnc (4720, enabled 4722, password set 4724) and added it to local Administrators (4732) via net.exe/net1.exe command line. Activity took seconds, and the account name mimics a service account. No later use of svcvnc found in this dataset (no logons, no other hosts). Status: suspicious, authorization unverified. MITRE: T1136.001, T1098.

<img width="2297" height="1946" alt="image" src="https://github.com/user-attachments/assets/a189469c-dfb3-4a3e-951d-ab2fe7fab56b" />


Code

index=botsv3 host="FYODOR-L" earliest="08/20/2018:10:08:35" latest="08/20/2018:12:00:00"
| stats count by sourcetype

shows what data exists on FYODOR-L in the two hours after the account was created (network, Sysmon, logons), so we know where to look for VNC or remote access.

finding:


<img width="2297" height="1957" alt="image" src="https://github.com/user-attachments/assets/253a206d-195a-4381-98d6-e3e591775d71" />

Telemetry review, FYODOR-L (10:08 to 12:00): Security, Sysmon, PowerShell, DNS, HTTP, TCP, SMB, and listening-port data exist for the host after svcvnc was created. This is enough to check for remote access.

Code

index=botsv3 host="FYODOR-L" earliest="08/20/2018:10:08:35" latest="08/20/2018:12:00:00" (5900 OR 5800 OR vnc OR tightvnc OR winvnc)
| stats count by sourcetype

Purpose: looks for VNC use after the account was created (VNC default ports 5900/5800, or VNC program names).


finding:

false positive: VNC network activity (FYODOR-L): One hit for VNC keywords after 10:08:35, a Chrome-to-Google QUIC session (UDP 443). Benign, discarded as noise.

<img width="2279" height="1865" alt="image" src="https://github.com/user-attachments/assets/77ca0f3e-4e13-4101-a560-be984237d953" />

Code

index=botsv3 host="FYODOR-L" earliest="08/20/2018:10:08:35" latest="08/20/2018:12:00:00" sourcetype="stream:tcp" (dest_port=5900 OR dest_port=5800 OR dest_port=3389 OR src_port=5900 OR src_port=3389)
| stats count by src_ip, dest_ip, dest_port

Purpose: looks for real VNC or Remote Desktop connections to or from the host (ports 5900, 5800, 3389) after the account was created, using port fields instead of text matching.

finding:

no results: this means no VNC or RDP traffic (TCP 5900, 5800, 3389) observed. No evidence svcvnc was used for remote access. Limitation: standard ports only.

<img width="2288" height="1649" alt="image" src="https://github.com/user-attachments/assets/ef2c3137-ed24-4568-8285-1469cad50938" />


Code

index=botsv3 host="FYODOR-L" earliest="08/20/2018:10:08:35" latest="08/20/2018:12:00:00" sourcetype="stream:tcp" NOT dest_ip=192.168.* NOT dest_ip=10.* NOT dest_ip=172.16.*
| stats count sum(bytes_out) as bytes_out by dest_ip, dest_port
| sort - bytes_out
| head 20

Purpose: lists the external destinations FYODOR-L sent the most data to after the account was created, which catches non-standard remote access or data leaving the host.


<img width="2301" height="1863" alt="image" src="https://github.com/user-attachments/assets/44cfff85-dadc-4026-a43f-76975a5e57c8" />


Findings: 

Suspicious external communication (FYODOR-L)
Host connected to 45.77.53.176 on port 3333 (commonly crypto-mining) and 3805 times on port 443 (consistent with beaconing). Same destination IP on both ports. Status: suspicious, pending process attribution.

Discarded: 34.215.24.225:9997 (default Splunk forwarder port, likely log forwarding). Remaining 443/80 destinations are CDN, Microsoft, and Google ranges.

Code

index=botsv3 "45.77.53.176"
| stats count min(_time) as first max(_time) as last by host, sourcetype
| convert ctime(first) ctime(last)

Purpose: shows which hosts talked to this IP, when it started, and which logs captured it. This tells us whether it began around the svcvnc creation at 10:08 and whether other machines are affected.

Finding: 

Suspicious external communication (FYODOR-L, ABUNGST-L)
Both hosts contacted 45.77.53.176 starting 10:01 and continuing through 11:59, with port 3333 and 3,805 connections on port 443 (beaconing). On FYODOR-L, contact began about 7 minutes before svcvnc was created. The same IP appears in email logs at 09:48. Status: suspicious, likely compromise, delivery vector unverified.


<img width="2304" height="1863" alt="image" src="https://github.com/user-attachments/assets/2f08e917-9149-472f-94d8-83019f7cdcea" />

Code

index=botsv3 "45.77.53.176" (sourcetype="stream:smtp" OR sourcetype="ms:o365:reporting:messagetrace")
| table _time host sourcetype src_ip dest_ip sender receiver SenderAddress RecipientAddress FromIP Subject

Purpose: shows who sent or received the 09:48 email tied to this IP, which could identify the initial infection.


<img width="3809" height="1872" alt="image" src="https://github.com/user-attachments/assets/a2039917-70de-4fc5-8095-4a8378dfc00a" />

Finding: 

Probable phishing leading to compromise (FYODOR-L)
At 09:48, 45.77.53.176 sent a spoofed IT email ("Quarentined email", sender it@frothly.com) to four users including fyodor@froth.ly. At 10:01 FYODOR-L began contacting the same IP, and at 10:08 svcvnc was created and made local admin. Status: likely compromise, with the user interaction (opening the email or attachment) unverified.
IOCs: 45.77.53.176 (ports 443, 3333), it@frothly.com (lookalike domain), subject "Quarentined email", account svcvnc.

Code

index=botsv3 host="FYODOR-L" sourcetype="xmlwineventlog:microsoft-windows-sysmon/operational" "45.77.53.176"
| head 3
| table _time _raw

Purpose: shows which process on FYODOR-L made the connection to the IP, which tells us what malware or tool was running.


<img width="3825" height="1860" alt="image" src="https://github.com/user-attachments/assets/54324972-88fe-4698-bbdd-fa09002dd1d7" />

Finding: 

Process attribution (FYODOR-L)
Sysmon EventCode 3 shows powershell.exe (PID 5588 as FyodorMalteskesko, PID 5448 as SYSTEM) connecting to 45.77.53.176:443 (vultr.com). The traffic continued through 11:59. This is consistent with PowerShell-based C2 beaconing. MITRE: T1059.001, T1071.001.
IOCs added: powershell.exe PID 5588 and 5448, destination 45.77.53.176.vultr.com.

Code

index=botsv3 host="FYODOR-L" sourcetype="wineventlog:microsoft-windows-powershell/operational"
| table _time EventCode Message
| sort _time

Purpose: shows the PowerShell script and commands that ran on FYODOR-L, which should reveal what the attacker executed (the 25 events on this host).

Finding:

PowerShell Empire-style C2 with registry persistence (FYODOR-L)
Obfuscated PowerShell disabled logging and bypassed AMSI at 10:01:44, then pulled a payload from 45.77.53.176. Payloads were stored in the registry (HKCU\...\Windows\Update, HKLM\...\Network\debug) and re-launched at 10:07, 10:11, and 11:32. The attacker later attempted to reach internal host 192.168.9.30:8080 (10:45) and loaded archive modules (10:47). Status: confirmed compromise. MITRE: T1059.001, T1562.001, T1027, T1112, T1071.001, T1573, T1560.
IOCs: registry values above, URIs /admin/get.php, /news.php, /login/process.php, cookie name PthAVgs, internal target 192.168.9.30


<img width="3818" height="1863" alt="image" src="https://github.com/user-attachments/assets/6cf4a6f4-4342-48f2-a641-94480d15e81b" />


<img width="3834" height="1863" alt="image" src="https://github.com/user-attachments/assets/390299f1-1927-432a-b3f4-4a353ad55721" />


<img width="3827" height="1869" alt="image" src="https://github.com/user-attachments/assets/5ca81e89-31ef-4baa-8413-666c8990163b" />


---

at this point with confirmation of a breaching the next immediate steps are Containment and remediation recommendations: 

Isolate FYODOR-L and ABUNGST-L

Block 45.77.53.176 and the spoofed sender

Disable svcvnc and remove it from administrators, 

Reset affected credentials and revoke sessions, SYSTEM-level PowerShell means treat the machine as fully compromised

Remove registry persistence, and review the other phishing recipients. Reimage affected hosts after evidence collection.

---


code

index=botsv3 "192.168.9.30"
| stats count min(_time) as first max(_time) as last by host, sourcetype
| convert ctime(first) ctime(last)

Purpose: shows which systems touched 192.168.9.30, to check whether the attacker spread beyond these two hosts.

finding: 

The IP was contacted by ABUNGST-L, FYODOR-L, BSTOLL-L, MKRAEUS-L, and JWORTOS-L. Most traffic began at 09:45, before the compromise, consistent with normal browsing. The attacker's only confirmed attempt was FYODOR-L at 10:45 (failed wget). A cluster of DNS and ICMP activity across BSTOLL-L, MKRAEUS-L, and hoth at 11:00:34, followed by Symantec alerts at 11:01, needs review. Status: lateral movement not confirmed.

<img width="3838" height="1865" alt="image" src="https://github.com/user-attachments/assets/c3f805f1-857a-47ff-ac37-35d6df1d753e" />

---

Code

index=botsv3 sourcetype="symantec:ep:packet:file" earliest="08/20/2018:11:00:00" latest="08/20/2018:11:02:00"
| head 3
| table _time host _raw

Purpose: shows what Symantec flagged at 11:01, which tells us whether that cluster was malicious activity or noise.

Lead review: Symantec events at 11:01 (MKRAEUS-L). Traffic was to splunk.froth.ly and vpn.froth.ly, both company infrastructure, and all of it was allowed. No malicious activity. Discarded as noise. Lateral movement to the internal server remains unconfirmed.


<img width="2292" height="1667" alt="image" src="https://github.com/user-attachments/assets/32a90f00-4ade-4ea8-a84f-f93f4cca133a" />


Code

index=botsv3 host="ABUNGST-L" sourcetype="xmlwineventlog:microsoft-windows-sysmon/operational" "45.77.53.176"
| rex "Name='Image'>(?<image>[^<]+)"
| rex "Name='User'>(?<user>[^<]+)"
| stats count by image, user

Purpose: ABUNGST-L also contacted the attacker's IP (1,070 events). This shows which process and user made those connections, to confirm it's a second compromised host.

finding:

powershell.exe as AzureAD\AlBungstein made 1,070 connections to 45.77.53.176 from 10:01 to 11:59, matching the FYODOR-L C2 activity. Al Bungstein is not among the observed phishing recipients, so the infection vector is unverified. Status: confirmed compromise. Recommend isolating and reimaging after evidence collection.
IOS added: user AlBungstein


<img width="2297" height="1701" alt="image" src="https://github.com/user-attachments/assets/8a44c744-6d0b-471f-a029-f5e79c69b7a4" />

Code

index=botsv3 host="ABUNGST-L" sourcetype="xmlwineventlog:microsoft-windows-sysmon/operational" earliest="08/20/2018:10:00:00" latest="08/20/2018:10:02:00"
| rex "<EventID>(?<eid>\d+)<"
| rex "Name='ParentImage'>(?<parent>[^<]+)"
| rex "Name='Image'>(?<image>[^<]+)"
| rex "Name='CommandLine'>(?<cmd>[^<]+)"
| table _time eid parent image cmd
| sort _time
| head 20

Purpose: shows the first processes that ran on ABUNGST-L, including what launched PowerShell.

finding:

The infection came through the browser, not through the phishing email.


<img width="3836" height="1851" alt="image" src="https://github.com/user-attachments/assets/30f6d74e-87ed-44e2-a528-92984d3ed716" />

---


## Indicators of Compromise

| Type | Value | Note |
|---|---|---|
| IP / host | `45.77.53.176` (`45.77.53.176.vultr.com`) | C2 server, also sent the phishing email |
| Ports | 443 (3,805 flows from FYODOR-L), 3333 (1 flow, 5.7 MB out, unexplained) | |
| URIs | `/admin/get.php`, `/news.php`, `/login/process.php` | Default Empire C2 paths |
| Cookie name | `PthAVgs` | |
| User-Agent | `Mozilla/5.0 (Windows NT 6.1; WOW64; Trident/7.0; rv:11.0) like Gecko` | Empire default |
| Stager key | `1AB<Yk6Z4#+vVu%o5}8&M-9UL~l|>0gP` | RC4 key in script blocks |
| Registry | `HKCU\Software\Microsoft\Windows\Update` (value `Update`) | Payload storage |
| Registry | `HKLM\Software\Microsoft\Network` (value `debug`) | Payload storage |
| Account | `svcvnc` | Backdoor local admin |
| Accounts | `FyodorMalteskesko`, `AlBungstein` | Compromised users |
| Email | `it@frothly.com`, subject "Quarentined email" | Lookalike domain vs `froth.ly` |
| Host | FYODOR-L, ABUNGST-L | Compromised endpoints |

## MITRE ATT&CK Mapping

| Tactic | Technique |
|---|---|
| Initial Access | T1566 Phishing (suspected), browser-based delivery on ABUNGST-L (unverified) |
| Execution | T1059.001 PowerShell |
| Defense Evasion | T1027 Obfuscated files, T1562.001 Impair defenses (script block logging, AMSI) |
| Persistence | T1112 Modify registry, T1136.001 Create local account |
| Privilege Escalation | T1098 Account manipulation (local Administrators) |
| Discovery | T1018 Remote system discovery (attempted probe of 192.168.9.30) |
| Collection | T1560 Archive collected data (suspected) |
| Command and Control | T1071.001 Web protocols, T1573 Encrypted channel |

## Noise Filtered (Not Findings)

- `SYSTEM`, machine accounts (`*$`), `LOCAL SERVICE`, `NETWORK SERVICE`, `DWM-*`, `UMFD-*` logons
- SEPM service logon failures (4625, status `0xC0000073`)
- QUIC traffic (UDP 443) from Chrome to Google
- Port 9997 traffic to 34.215.24.225 (Splunk forwarding)
- Symantec events to `splunk.froth.ly` and `vpn.froth.ly`
- Traffic to 192.168.9.30 (internal web server `hoth`) that began before the compromise


**Eradication and recovery**
5. Remove the two registry persistence values.
6. Review the other phishing recipients (bstoll, bgist, ghoppy).
7. Reimage both hosts after evidence collection.

## Telemetry Gaps

- Only 3 failed-logon events (4625) in the dataset.
- No record of whether recipients opened the phishing email.
- ABUNGST-L's browser lure (link, download, or page) is not visible.
- Sysmon `UtcTime` does not match Splunk event time, so Splunk time was used.
- No EDR data, and the port 3333 flow was not explained.
- Scoping of 192.168.9.30 was not fully resolved.


