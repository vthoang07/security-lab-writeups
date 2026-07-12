# CWE-319 in Practice: Telnet Credential Sniffing via MITM

## 1. TL;DR

Reproduced a real-world credential exposure scenario in an isolated GNS3 lab: a Cisco router with Telnet management access, an attacker on the same LAN, a victim workstation using SecureCRT with Telnet protocol. Demonstrated that switched network segmentation does not prevent credential leakage — an on-path attacker using ARP spoofing intercepts the full session in cleartext. Extracted VTY and enable-mode credentials with two independent tools (arpspoof + Wireshark; bettercap + tcpdump). Deployed SSH remediation on the router, captured post-mitigation traffic, and verified the credentials are no longer recoverable.

---

## 2. Introduction

### 2.1 CWE-319 Overview

CWE-319 — _Cleartext Transmission of Sensitive Information_ — describes any situation where credentials, session tokens, configuration data, or other sensitive material traverses a communication channel without cryptographic protection. The vulnerability class is protocol-agnostic; Telnet, FTP, HTTP, unencrypted SMTP, and legacy SNMPv1/v2c all qualify.

The classic example is Telnet (RFC 854, 1983): each keystroke is transmitted as a byte on the wire, and the server echoes it back unless echo suppression is negotiated during password prompts. Even with echo suppression, the client-to-server direction remains cleartext — the password is fully recoverable from the packet payload.

### 2.2 Why Plaintext Protocols Are Dangerous

The common assumption is that being on a switched LAN provides isolation: "the switch only forwards traffic to the correct port, so my session is private." This assumption is false. Switch MAC learning can be subverted by ARP cache poisoning, MAC flooding, or physical port access. Once an attacker is on-path, cleartext protocols provide zero confidentiality.

The severity is amplified in network device management. A leaked VTY password grants administrative access to a router or switch — the attacker gains the ability to reconfigure ACLs, redirect traffic, exfiltrate configurations containing further credentials, or use the device as a pivot into other network segments.

---

## 3. Motivation

During my internship at a Vietnamese telecom operator, I observed an anti-pattern in the network operations workflow: engineers using **SecureCRT** — a commercial terminal client with full SSH2 support — configured with **Telnet as the connection protocol** for router management. The client's cryptographic capabilities were effectively disabled by the protocol choice.

The root cause was not a technology gap; SSH was available on both client and server. It was a configuration and process gap: session templates defaulted to Telnet, and there was no policy or audit forcing the switch to SSH. This lab reproduces the observed pattern in a controlled environment to quantify the risk and validate a remediation path.

The scenario is anonymized. No production traffic was intercepted, no production credentials appear in this repository, and the lab is fully isolated from any real network.

---

## 4. Lab Setup

### 4.1 Topology
![Network topology](configs/topology.png)
Single flat `/24` subnet, one L2 switch, three endpoints:
- **R1**: Cisco 7200 series (Dynamips), IOS 15.2(4)S5, acting as the managed network device.
- **Kali Linux**: attacker workstation, VirtualBox VM, 2 GB RAM.
- **Windows 10 LTSC**: victim workstation running SecureCRT 9.7.3, VirtualBox VM.

Both VMs are integrated into GNS3 via the VirtualBox emulator. Windows Firewall is disabled on the victim to remove noise unrelated to the vulnerability under study.

### 4.2 Threat Model

| Element | Description |
|---|---|
| **Attacker profile** | Insider (unprivileged employee or compromised endpoint) on the same broadcast domain. Skill level: junior. No prior credentials required. |
| **Asset** | Administrative credentials for the network core router (VTY password + enable secret). |
| **Attack vector** | Layer 2 adjacency + cleartext protocol on management channel. |
| **Impact** | Full administrative control of the router upon credential capture. Enables configuration change, traffic redirection, downstream credential harvesting from device config, network pivoting. |
| **CVSS v3.1** | `AV:A/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H` → **Base 9.6 (Critical)** |
| **Prerequisite** | Attacker must reach the same L2 segment as either the management workstation or the router. |

### 4.3 Credentials

Lab-only, published intentionally as part of the evidence chain:

| Purpose | Value |
|---|---|
| VTY password (Telnet) | `Cisco@2025` |
| Enable secret | `EnableCisco@2025` |
| SSH username | `admin` |
| SSH password | `AdminSSH@2025` |

### 4.4 Environment

| Component | Version |
|---|---|
| GNS3 | 2.2.52 |
| Oracle VM VirtualBox | 7.2.10 |
| Kali Linux | rolling (2025 Q4 image) |
| Cisco IOS image | c7200-adventerprisek9-mz.152-4.S5 |
| Windows 10 | LTSC 21H2 |
| SecureCRT | 9.7.3 (30-day evaluation) |
| bettercap | 2.32+ |
| Wireshark / tshark | 4.6.7 |

---

## 5. Phase 1 — Reconnaissance

The reconnaissance phase establishes attack surface visibility from the attacker's viewpoint. All scans are run from Kali (`192.168.1.10`) against the isolated `/24` subnet.

### 5.1 Network Discovery

**Question**: *How many hosts are alive in this subnet, and what do their MAC addresses tell me about the environment?*

ARP-based host discovery scans the local segment without triggering higher-layer probes:

```bash
sudo nmap -sn -n --max-retries 1 --host-timeout 5s 192.168.1.0/24 -oN nmap_discovery.txt
```

Flag rationale:
- `-sn` — ping scan (no port scan).
- `-n` — skip DNS resolution (no DNS server in isolated lab, avoids resolver hang).
- `--max-retries 1` and `--host-timeout 5s` — bounded per-host time. Without these bounds, nmap can hang on GNS3 topologies with unpredictable ARP response timing.

Result:

```text
Nmap scan report for 192.168.1.1
Host is up (0.0086s latency).
MAC Address: CA:01:82:AC:00:00 (Unknown)
Nmap scan report for 192.168.1.20
Host is up (0.0031s latency).
MAC Address: 08:00:27:C5:82:3A (Oracle VirtualBox virtual NIC)
Nmap scan report for 192.168.1.10
Host is up.
Nmap done: 256 IP addresses (3 hosts up) scanned in 2.29 seconds
```
Three hosts identified. The MAC OUI `08:00:27` on `192.168.1.20` reveals it is a VirtualBox VM — an information leak indicating a virtualized environment. In a real engagement this signals dev/test infrastructure or potentially a honeypot, and would prompt adjustment to risk tolerance.

**New question raised**: *Which of these hosts is the highest-value target?*

### 5.2 Target Prioritization

Before enumerating services, prioritize based on expected value:

| Host | Attack Value | Reasoning |
|---|---|---|
| `192.168.1.1` (gateway) | High | Controls network flow. Compromise = full traffic visibility, config exfiltration, pivot capability. |
| `192.168.1.20` (workstation) | Medium | May hold session tokens or cached credentials for infrastructure. Secondary pivot path. |
| `192.168.1.10` (Kali) | N/A | Attacker. |

The router is the primary target. The workstation is enumerated in parallel because it may contain credentials or an active session to the router, and because it opens alternative attack vectors (relay, session hijacking) that must be weighed before committing.

**New question raised**: *What services does each target expose, and what versions?*

### 5.3 Service Enumeration

**Windows 10 workstation** (`192.168.1.20`):

```bash
sudo nmap -sS -sV -Pn -n -p- 192.168.1.20 -oN nmap_win10_full.txt
```

Flag rationale:
- `-sS` — SYN scan: faster and stealthier than full TCP connect.
- `-sV` — service version detection, enables CVE correlation.
- `-Pn` — host already confirmed up; skip ping to avoid ICMP-block false negatives.
- `-n` — no DNS resolution.
- `-p-` — all 65535 ports. Windows uses dynamic RPC ports (49152+) outside the default top-1000 range; missing them means missing significant attack surface.

Results:
```text
PORT      STATE SERVICE       VERSION
135/tcp   open  msrpc         Microsoft Windows RPC
139/tcp   open  netbios-ssn   Microsoft Windows netbios-ssn
445/tcp   open  microsoft-ds?
5040/tcp  open  unknown
5357/tcp  open  http          Microsoft HTTPAPI httpd 2.0 (SSDP/UPnP)
7680/tcp  open  pando-pub?
49664-49667/tcp open msrpc    Microsoft Windows RPC
62804-62806/tcp open msrpc    Microsoft Windows RPC
```
Standard Windows profile. SMB (139, 445) is the most interesting attack surface here — flagged for deeper analysis in section 5.4.

**Cisco router R1** (`192.168.1.1`):

```bash
sudo nmap -sS -sV -Pn -n 192.168.1.1 -oN nmap_r1_baseline.txt
```

Rationale for the difference from the workstation scan: `-p-` is omitted because Cisco routers typically expose only management ports (22, 23, 80/443, 161). Full port scans on network devices cost time without adding insight — domain knowledge overrides brute-force scanning.

Results:
```text
PORT   STATE SERVICE VERSION
23/tcp open  telnet  Cisco router telnetd
```
**Key finding**: R1 has Telnet listening on port 23 by default. This is the baseline behavior of Cisco IOS — VTY lines are enabled for Telnet out of the box. Without configured credentials, the router rejects logins:
```text
$ telnet 192.168.1.1
Trying 192.168.1.1...
Connected to 192.168.1.1.
Escape character is '^]'.
Password required, but none set
Connection closed by foreign host.
```
Once an administrator configures a VTY password (a required step to actually use remote management), the service becomes fully exploitable via CWE-319. **The administrator did not need to enable Telnet — they only need to configure credentials on a service that is already enabled.** This is the exact anti-pattern observed in the field.

**New question raised**: *Is Telnet the best vector, or is SMB on the workstation an easier target?*

### 5.4 Alternative Vector Analysis — Why Not SMB

A common attacker instinct on seeing SMB ports is to check for relay attacks, SMBv1 downgrade, or null session enumeration. Verified with:

```bash
sudo nmap -Pn -n --script "smb-os-discovery,smb-security-mode,smb2-security-mode,smb-protocols" -p 139,445 192.168.1.20 -oN nmap_win10_smb.txt
```
```text
Host script results:
| smb2-security-mode:
|   3.1.1:
|_    Message signing enabled but not required
| smb-protocols:
|   dialects:
|     2.0.2
|     2.1
|     3.0
|     3.0.2
|_    3.1.1
```
Findings:
- **SMBv1 is disabled** — not in the dialect list. Windows 10 removed SMBv1 by default from build 1709 onwards. SMB1-specific attacks are not applicable.
- **Message signing "enabled but not required"** — permits SMB relay in theory but requires `ntlmrelayx`, victim-triggered authentication, and a target service accepting NTLM. Setup cost is significantly higher than ARP spoofing.

Two reasons SMB is not chosen as the primary attack vector:

1. **Scope mismatch**: SMB relay maps to CWE-294 / CWE-287, not CWE-319. Chasing it would broaden the vulnerability class beyond the stated focus of this lab.
2. **Root cause fidelity**: the original observation was a Telnet/SecureCRT anti-pattern, not an SMB issue. Choosing Telnet keeps the lab aligned with the real-world scenario being reproduced.

The SMB scan is retained as evidence that alternative vectors were considered and consciously dismissed — not overlooked.

**New question raised**: *How do I exploit Telnet from an attacker on the same LAN when the switch prevents passive sniffing?*

### 5.5 Reconnaissance Summary

| Target | Notable Findings | Chosen as Target |
|---|---|---|
| `192.168.1.20` (Win10) | Modern SMB (2.0.2–3.1.1), Windows RPC surface | No — modern SMB has signing/negotiation; not CWE-319 |
| `192.168.1.1` (R1) | **Telnet enabled by default on VTY** | **Yes** — matches CWE-319 root cause |

R1 is the attack target. Phase 2 configures credentials on the VTY line (the missing step for the service to be exploitable), then intercepts the login session from the victim workstation using ARP spoofing.

---

## 6. Phase 2 — Credential Interception

Phase 1 confirmed the target: R1's Telnet service. Phase 2 exploits it. Like reconnaissance, exploitation is question-driven — each sub-phase answers a specific assumption the attacker must validate before proceeding to the next.

Prerequisite: R1 must have configured VTY credentials for Telnet to be exploitable. The lab administrator configures them at this point, mirroring the real-world scenario where the router is actively used for management:
```text
R1(config)# enable secret EnableCisco@2025
R1(config)# line vty 0 4
R1(config-line)# password Cisco@2025
R1(config-line)# login
R1(config-line)# transport input telnet
R1(config-line)# exec-timeout 30 0
```
Full configuration file: [`configs/r1_telnet_vulnerable.txt`](./configs/r1_telnet_vulnerable.txt).

### 6.1 Baseline Observation — Passive Sniffing Fails

**Question**: *Is being on the same LAN enough to sniff the victim's Telnet session?*

A common misconception is that a shared broadcast domain implies shared traffic visibility. This assumption dates back to the hub era. Modern switches use MAC learning: after the first few frames, unicast traffic between two endpoints is forwarded only to the correct ports. An attacker's NIC on a third port sees nothing.

Test setup:
1. Kali starts Wireshark on `eth0` with filter `tcp.port == 23` (Telnet port).
2. Victim (Win10) opens a Telnet session to R1 and logs in with the configured credentials.
3. Kali observes captured packets.

Result: `Displayed: 0`. Wireshark captures no Telnet traffic despite the session running on the same subnet.

![Baseline no-MITM](evidence/phase2-exploit/wireshark_no_mitm.png)

This confirms the switch is functioning as designed. Passive sniffing is insufficient. The attacker must actively insert themselves into the traffic path.

**New question raised**: *How does the attacker force the victim's traffic through their own NIC?*

### 6.2 Manual MITM — ARP Spoofing with arpspoof

**Question**: *Can I poison ARP caches on both endpoints to route traffic through Kali?*

ARP has no authentication mechanism. A host receiving an ARP reply updates its cache immediately, regardless of whether it asked. This is CWE-940 (Improper Verification of Source of a Communication Channel) at the ARP layer, and it enables the ARP spoofing attack.

Two spoofing directions are needed because TCP is bidirectional:
- Poison the victim's cache so `192.168.1.1` (router) resolves to Kali's MAC.
- Poison the router's cache so `192.168.1.20` (victim) resolves to Kali's MAC.

Single-direction poisoning captures only half the conversation, which is enough to extract client-side credentials but misses server responses — weakening evidence quality.

**Enable IP forwarding on Kali:**

```bash
sudo sysctl -w net.ipv4.ip_forward=1
```

Without this, packets arrive at Kali but are dropped instead of forwarded. The victim loses connectivity, and the attacker is immediately detectable via disrupted service.

**Verify ARP baseline on victim:**
```text
C:> arp -a
Interface: 192.168.1.20
Internet Address      Physical Address      Type
192.168.1.1           ca-01-82-ac-00-00     dynamic
192.168.1.10          08-00-27-8a-35-d2     dynamic
```
`192.168.1.1` maps to R1's real MAC `ca-01-82-ac-00-00`.

**Launch bidirectional spoofing** in two Kali terminals:

Terminal 1 — poison victim:
```bash
sudo arpspoof -i eth0 -c both -t 192.168.1.20 192.168.1.1
```

Terminal 2 — poison router:
```bash
sudo arpspoof -i eth0 -c both -t 192.168.1.1 192.168.1.20
```

Flag rationale:
- `-i eth0` — interface for ARP replies.
- `-c both` — restore both target ARP caches with real MAC on shutdown (clean exit).
- `-t <target> <impersonate>` — send falsified ARP replies to `target`, claiming `impersonate` is-at Kali's MAC.

**Verify poisoning on victim:**
```text
C:> arp -a
Interface: 192.168.1.20
Internet Address      Physical Address      Type
192.168.1.1           08-00-27-8a-35-d2     dynamic
192.168.1.10          08-00-27-8a-35-d2     dynamic
```
`192.168.1.1` now maps to Kali's MAC `08-00-27-8a-35-d2` — same as `192.168.1.10`. Both point to Kali. Traffic destined for the router is silently redirected through the attacker.

**Capture the Telnet session:**

Kali starts Wireshark on `eth0`, filter `tcp.port == 23`. Victim opens SecureCRT, connects to `192.168.1.1` via **Telnet protocol** (not SSH — SecureCRT supports both, and the choice is what makes the session vulnerable), and logs in:
- VTY password: `Cisco@2025`
- Enable: `enable` → `EnableCisco@2025`
- Command: `show version`
- Exit.

Wireshark now shows dozens of Telnet packets. Right-click any packet → Follow → TCP Stream:

![Wireshark-Telnet-Stream](evidence/phase2-exploit/wireshark_telnet_stream.png)

Both credentials are recovered in cleartext: `Cisco@2025` and `EnableCisco@2025`.

Two artifacts of Telnet's default behavior are visible in the output:
- **Double characters** (`ss`, `hh`, `oo`) in the command portion — Telnet echoes each keystroke by default. Both client-sent and server-echoed characters appear in the same stream.
- **Single characters** in the password portion — the server disables echo during password prompts (Telnet `WILL ECHO` / `DO ECHO` negotiation). The password is still cleartext on the wire; the server just doesn't echo it back to hide it from the terminal display.

This distinction matters: echo suppression is a UX feature (hiding the password from someone looking at the screen), not a security control. The bytes are unencrypted regardless.

**Cleanup** — critical to avoid leaving the victim in a broken state:

```bash
# In each arpspoof terminal:
Ctrl+C

# On Kali:
sudo sysctl -w net.ipv4.ip_forward=0
```

The `-c both` flag causes arpspoof to send corrective ARP replies with the real MACs before exiting. Verify on the victim that `192.168.1.1` resolves back to R1's real MAC before considering the phase complete.

**New question raised**: *This works, but requires two processes and manual Wireshark analysis. Is there a more integrated toolchain?*

### 6.3 Automated MITM — Bettercap

**Question**: *Can a single tool consolidate ARP spoofing and packet capture, and how does the workflow compare to the manual approach?*

Bettercap is a Go-based framework that consolidates MITM setup into a single interactive shell with modules for ARP spoofing, DNS spoofing, sniffing, credential parsing, and more. This sub-phase runs the same attack as 6.2 using bettercap to compare the operator experience.

**Start bettercap on Kali:**

```bash
sudo bettercap -iface eth0
```

**Configure ARP spoofing** in the bettercap shell:
```
set arp.spoof.targets 192.168.1.20
set arp.spoof.internal true
set arp.spoof.fullduplex true
arp.spoof on
```
Key difference from manual approach: `arp.spoof.fullduplex true` performs bidirectional poisoning in a single module. No second process needed. Bettercap also enables IP forwarding automatically (`arp.spoof enabling forwarding` appears in the log). Two manual steps collapse into one flag.

**Verify poisoning** — same `arp -a` check on the victim, same result: `192.168.1.1` maps to Kali's MAC.

**Attempted native sniffing**:
```
set net.sniff.output /home/kali/lab_cwe-319/bettercap/5c_bettercap.pcap
set net.sniff.verbose false
net.sniff on
```
Expected: bettercap captures Telnet traffic to the pcap file and prints credential events to the console.

Actual: no packets written to the pcap file, no events on the console — despite `arp.spoof` running correctly and `tcpdump` verifying that traffic is routed through Kali.

**Verification that traffic does reach Kali** (run in a separate terminal while attack is active):

```bash
sudo tcpdump -i eth0 -n host 192.168.1.20 and host 192.168.1.1
```

Ping from the victim to R1 shows the ICMP round-trip twice — once as Kali receives it, once as Kali forwards it. Traffic is indisputably passing through the attacker's NIC. The failure would probably be in bettercap's `net.sniff` module, not in the MITM chain.

**Workaround with tcpdump**:

Keep bettercap running for ARP spoofing. Capture with tcpdump in a separate terminal:

```bash
sudo tcpdump -i eth0 -w /home/kali/lab_cwe-319/bettercap/5c_bettercap.pcap 'tcp port 23'
```

Run the same SecureCRT Telnet session as in 6.2. Analyze afterwards:

```bash
tshark -r /home/kali/lab_cwe-319/bettercap/5c_bettercap.pcap -q -z follow,tcp,ascii,0
```

Output confirms credentials are captured in cleartext, identical to the manual arpspoof approach.

**Honest assessment of automated tooling**:

The theoretical advantage of bettercap was consolidation: one tool, one workflow. In practice for this lab, the `net.sniff` module failed silently, forcing a fallback to tcpdump. The final capture pipeline (bettercap for MITM, tcpdump for capture, tshark for analysis) uses three tools where the manual approach used two (arpspoof, Wireshark).

This is a pattern worth noting: monolithic frameworks trade granular control for convenience, and when one module fails, the entire workflow can degrade. Unix philosophy — small tools with clear interfaces — is often more resilient. Bettercap is faster when it works; the manual chain is more debuggable when it doesn't.

**Cleanup**:

***In bettercap***:
```
arp.spoof off
quit
```
***On Kali***:
```
sudo sysctl -w net.ipv4.ip_forward=0
```
***Verify on victim***:
```
arp -a  # Confirm 192.168.1.1 restored to R1's real MAC.
```
**New question raised**: *What is the actual impact of this credential exposure, and how do I fix it?*

---

## 7. Impact Assessment

The credentials extracted in Phase 2 are not low-value assets. This section quantifies what an attacker can do with `Cisco@2025` and `EnableCisco@2025` in a realistic telecom environment.

### 7.1 Immediate Capabilities

With VTY password + enable secret on the core router, an attacker gains **privilege level 15** — full administrative control equivalent to the original administrator:

- **Read the full running configuration**, including any other credentials stored on the device: SNMP community strings, RADIUS/TACACS+ keys, IPsec pre-shared keys, BGP peer passwords. Cisco stores many of these as `password 7` (reversible weak encryption) or cleartext.
- **Modify access control lists**, exposing internal segments to the attacker's chosen source IP.
- **Redirect traffic** via static routes or Policy-Based Routing, enabling further MITM against inter-segment communication.
- **Enable additional management protocols** silently (SNMPv1 write access, HTTP with default credentials) to maintain persistent backdoor access even after the original credentials rotate.
- **Modify or disable logging** to hide the intrusion.

### 7.2 Downstream Impact

The router is not an endpoint — it is a chokepoint. Compromising it enables second-order attacks that the initial CWE-319 exposure does not immediately convey:

- **Credential harvesting from device config**: `show running-config` on a real production router typically exposes 5-15 additional credentials. Each is a lateral movement opportunity.
- **Pivot into management VLAN**: routers often bridge management and production VLANs. Compromise gives L3 visibility into segments the attacker could not previously reach.
- **Configuration tampering for supply chain**: modifying route advertisements or QoS policies to affect downstream customers of the telecom operator, without disrupting service enough to trigger alerts.
- **Persistence via IOS image replacement**: an attacker with enable access can upload a modified IOS image (`copy tftp: flash:`), then set boot variable to load it. Survives reboot, config wipe, and password recovery.

### 7.3 CVSS v3.1 Scoring

| Metric | Value | Justification |
|---|---|---|
| Attack Vector (AV) | Adjacent (A) | Attacker must be on the same broadcast domain to perform ARP spoofing. |
| Attack Complexity (AC) | Low (L) | ARP spoofing is well-documented, tooling is mature. |
| Privileges Required (PR) | None (N) | Attacker needs no credentials to initiate the attack. |
| User Interaction (UI) | None (N) | Passive interception of the administrator's session; no user action beyond routine work. |
| Scope (S) | Changed (C) | Compromise of the router affects resources beyond the router itself (downstream network). |
| Confidentiality (C) | High (H) | Full administrative visibility. |
| Integrity (I) | High (H) | Configuration and traffic redirection possible. |
| Availability (A) | High (H) | Attacker can shut down interfaces, corrupt routing, wipe configuration. |

**Base Score: 9.6 (Critical)**

Vector string: `CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H`

### 7.4 Detection Difficulty

The attack leaves few forensic traces on the router:

- **No failed login attempts** — the attacker uses valid credentials.
- **No unusual command patterns** — an attacker with router administrative context knows what commands look routine.
- **ARP spoofing detection** requires monitoring on switches (DHCP Snooping, Dynamic ARP Inspection). Without these, the poisoning is invisible from the router's perspective.
- **NetFlow / IPFIX** could reveal an unusual host acting as a gateway (MAC address inconsistency with baseline), but requires active flow analysis, not standard on many operator networks.

The realistic detection window is on the order of days to weeks after initial compromise, and often the compromise is discovered only through second-order effects (unusual routing behavior, third-party reports).

---

## 8. Phase 3 — Remediation

The vulnerability is not in Telnet as a protocol — it is in the choice to use Telnet when SSH is available on the same client, same server, same network. Remediation is therefore not a technical challenge but a configuration and process change.

This phase implements SSH on R1, disables Telnet at the transport level, verifies the mitigation with a post-remediation capture, and documents a residual cryptographic weakness that emerged during validation.

### 8.1 SSH Migration

**Question**: *What is the minimum configuration to replace Telnet with SSH on Cisco IOS while maintaining administrative access?*

SSH on Cisco IOS requires four preconditions: a hostname, a domain name, an RSA keypair, and a local user database (unlike Telnet, which authenticates against a line password).

**Full remediation configuration on R1:**
```
R1(config)# hostname R1
R1(config)# ip domain-name mobifone.lab
R1(config)# username admin privilege 15 secret AdminSSH@2025
R1(config)# crypto key generate rsa modulus 2048
R1(config)# ip ssh version 2
R1(config)# ip ssh time-out 60
R1(config)# ip ssh authentication-retries 3
R1(config)# line vty 0 4
R1(config-line)# no password
R1(config-line)# transport input ssh
R1(config-line)# login local
R1(config-line)# exec-timeout 30 0
R1(config-line)# exit
R1(config)# exit
R1# write memory
```
Command rationale:
- `ip domain-name` — required for RSA key generation. Cisco IOS uses `hostname.domain` as the key label.
- `username admin privilege 15 secret ...` — SSH requires user accounts, not line passwords. `privilege 15` grants direct enable-mode access on login, matching the operational workflow.
- `crypto key generate rsa modulus 2048` — 2048-bit is the current minimum recommended by NIST SP 800-131A.
- `ip ssh version 2` — enforces SSHv2. SSHv1 has known cryptographic weaknesses and is deprecated.
- `no password` on VTY — removes the legacy Telnet credential from the configuration, ensuring authentication happens only via the local user database.
- `transport input ssh` — this is the actual fix. It rejects any protocol that is not SSH at the transport layer, before authentication logic runs.

Full configuration file: [`configs/r1_ssh_hardened.txt`](./configs/r1_ssh_hardened.txt).

**New question raised**: *Does the router actually reject Telnet now, and does SSH work from the attacker's viewpoint?*

### 8.2 Verification

**Telnet rejection** — from Kali:

```bash
$ telnet 192.168.1.1
Trying 192.168.1.1...
telnet: Unable to connect to remote host: Connection refused
```

Compare with Phase 1's pre-remediation behavior (`Password required, but none set`): the router now closes the connection at the TCP level, not at the application layer. Port 23 is no longer listening — the SSH configuration has removed Telnet from the transport list.

**SSH from modern OpenSSH client** — first attempt:

```bash
$ ssh admin@192.168.1.1
Unable to negotiate with 192.168.1.1 port 22: no matching key exchange method found. 
Their offer: diffie-hellman-group-exchange-sha1,diffie-hellman-group14-sha1,diffie-hellman-group1-sha1
```

Modern OpenSSH (8.0+) disables SHA-1-based key exchange algorithms by default. Cisco IOS 15.2 offers only these SHA-1 algorithms.

Attempt 2 — override KEX:
```bash
$ ssh -oKexAlgorithms=+diffie-hellman-group14-sha1 admin@192.168.1.1
Unable to negotiate with 192.168.1.1 port 22: no matching host key type found. 
Their offer: ssh-rsa
```

`ssh-rsa` (RSA with SHA-1 signature) is also disabled in modern OpenSSH.

Attempt 3 — override host key:
```bash
$ ssh -oKexAlgorithms=+diffie-hellman-group14-sha1 \
      -oHostKeyAlgorithms=+ssh-rsa \
      admin@192.168.1.1
[negotiation failure on cipher]
```

Attempt 4 — override cipher:
```bash
$ ssh -oKexAlgorithms=+diffie-hellman-group14-sha1 \
      -oHostKeyAlgorithms=+ssh-rsa \
      -oCiphers=+aes128-cbc,3des-cbc \
      admin@192.168.1.1
[negotiation failure on MAC]
```

Full override chain required to complete negotiation:

```bash
$ ssh -oKexAlgorithms=+diffie-hellman-group14-sha1 \
      -oHostKeyAlgorithms=+ssh-rsa \
      -oCiphers=+aes128-cbc,3des-cbc \
      -oMACs=+hmac-sha1 \
      admin@192.168.1.1
```

Login succeeds with password `AdminSSH@2025`. The client had to weaken its policy across **four cryptographic dimensions** (key exchange, host key, cipher, MAC) to establish a session. This is a strong signal that the router's cryptographic posture is misaligned with current standards — a finding explored further in Section 8.3.

**Post-remediation MITM capture** — repeat the arpspoof / SecureCRT attack from Phase 2, this time targeting port 22:

```bash
sudo tcpdump -i eth0 -w /home/kali/lab_cwe-319/bettercap/6f_ssh_encrypted.pcap 'tcp port 22'
```

SecureCRT is used as the SSH client on the victim workstation — it supports the legacy algorithms natively and does not require override configuration, unlike OpenSSH. This is itself a security-relevant observation: broader algorithm support in commercial clients (SecureCRT, PuTTY) can mask cryptographic weakness that modern free clients (OpenSSH) surface as errors.

Analyze:

```bash
tshark -r 6f_ssh_encrypted.pcap -q -z follow,tcp,ascii,0
```

Output — cleartext portions only:
```
SSH-2.0-SecureCRT_9.7.3 (x64 build 3916)
SSH-2.0-Cisco-1.25
[algorithm negotiation lists — cleartext by design]
[server host key + signature — cleartext by design]
[opaque encrypted payload thereafter, no recognizable content]
```
Neither the username `admin` nor the password `AdminSSH@2025` appears anywhere in the stream. All content after the key exchange completion is encrypted with the negotiated session keys.

**Side-by-side evidence**:

| Aspect | Telnet (Phase 2) | SSH (Phase 3) |
|---|---|---|
| Credential visibility | Cleartext, extracted in seconds | Encrypted, not recoverable |
| Session commands | Full command + output visible | Binary, opaque |
| Metadata leak | Everything | Banner + algorithm negotiation only |
| Attack effort to recover credentials | Minimal (Follow TCP Stream) | Cryptographically infeasible (with current algorithms) |
| Client policy compliance | Any Telnet client works | Modern clients require policy override |

The mitigation is verified. CWE-319 is closed for this management channel.

However, the four-dimensional policy weakening required to establish the SSH session was not incidental — it exposed a distinct cryptographic weakness in the server's algorithm support. The next section examines this residual risk.

### 8.3 Residual Risk — CWE-327

**Question**: *What is the nature of the cryptographic weakness that SSH remediation exposed?*

The four-dimensional override in Section 8.2 revealed that Cisco IOS 15.2 supports only:
- **Key exchange**: `diffie-hellman-group-exchange-sha1`, `diffie-hellman-group14-sha1`, `diffie-hellman-group1-sha1`
- **Host key algorithms**: `ssh-rsa` (RSA with SHA-1 signature)
- **Ciphers**: AES-CBC and 3DES-CBC variants
- **MACs**: HMAC-SHA1, HMAC-MD5 variants

Every algorithm relies on SHA-1 or older primitives. This maps to **CWE-327: Use of a Broken or Risky Cryptographic Algorithm**.

The practical implications:

- **SHA-1 collision attacks** are demonstrated (SHAttered, 2017; SHA-1 is a Shambles, 2020). While no practical SSH-session attack exploits this yet, the trend is unfavorable. NIST deprecated SHA-1 for digital signatures in 2013; commercial migration continues.
- **RSA with SHA-1 signature** is disabled by default in OpenSSH 8.8+ (2021). Any client following current best practices will refuse to connect without explicit override — pushing operators toward policy weakening as a workaround.
- **3DES cipher** provides only ~112 bits of effective security and is affected by the Sweet32 birthday attack against 64-bit block ciphers.
- **CBC mode without Encrypt-then-MAC extension** is vulnerable to the theoretical CBC padding oracle attacks documented in RFC 4344.

**None of these are practical attacks against a single SSH session in isolation.** The point is not that an attacker can decrypt this specific session — it's that the cryptographic posture is fragile and lags behind current standards by roughly a decade.

**Root cause** is not misconfiguration on the router; it is the age of the Cisco IOS 15.2 image. Support for SHA-2 KEX (`diffie-hellman-group14-sha256`, `diffie-hellman-group16-sha512`), Ed25519 host keys, and modern AEAD ciphers (`aes128-gcm@openssh.com`, `chacha20-poly1305@openssh.com`) requires IOS 15.5+ or IOS-XE.

**Remediation for CWE-327** — organizational, not technical:

- Track Cisco EoS (End of Sale) and EoL (End of Life) dates for deployed IOS versions. IOS 15.2 mainline reached EoS in 2018.
- Include IOS version audit in security baseline checks. Detect versions with SHA-1-only SSH via automated tooling (Nmap `ssh2-enum-algos` script, or dedicated inventory systems).
- Plan hardware refresh cycles that account for IOS feature availability, not just performance and warranty.

**New question raised**: *Beyond crypto, what other design weaknesses does SSH inherit that CWE-319 mitigation alone does not address?*

### 8.4 Beyond the Bytes — Protocol-Level Information Leak

SSH encrypts payload but does not conceal protocol metadata. Even with strong cryptography, the following remain visible to a passive observer:

- **Server banner** — `SSH-2.0-Cisco-1.25` identifies vendor and often version.
- **Algorithm negotiation** — the server's algorithm offer is a fingerprint of the exact IOS build.
- **Traffic patterns** — session start/end, packet timing, approximate payload sizes.

These enable targeted vulnerability research (an attacker knows precisely which IOS version to search for CVEs against) and long-term traffic analysis.

Mitigation at this layer is outside the scope of CWE-319 but worth noting for a defense-in-depth posture:
- **Jump host / bastion** — administrators SSH to a hardened jump host, which then SSH-hops to network devices. Attacker on the management LAN sees only jump-host-to-device traffic, not administrator-to-device.
- **Out-of-band management network** — physically separate management VLAN or dedicated management interfaces, reachable only via VPN.
- **VPN wrap** — administrators connect over WireGuard/IPsec to a management gateway before initiating SSH. Metadata is hidden from LAN observers.

These are not CWE-319 fixes. They are what a mature security posture layers on top after CWE-319 is closed.

---

## 9. Lessons Learned

Not "what the tool did", but what this lab surfaced about how CWE-319 exists in real environments and what makes remediation harder than it looks.

### 9.1 The Vulnerability Is a Choice, Not a Bug

Every technical component in this scenario supported SSH:
- Cisco IOS 15.2 has SSH built in.
- SecureCRT 9.7.3 has SSH2 as the default protocol.
- The Windows workstation had no restriction on running SSH clients.

The vulnerability existed because someone selected Telnet in a dropdown menu. There was no missing dependency, no legacy system, no vendor limitation. CWE-319 in this case is a UX artifact — a default setting, a session template, a habit — not a technology gap.

This reframes remediation. The technical fix (`transport input ssh`) takes 30 seconds. The organizational fix (session template standardization, protocol audit, onboarding training) takes weeks. Portfolio writeups that focus on the former without the latter miss the actual difficulty.

### 9.2 Switched Segmentation Is Not a Security Boundary

Section 6.1 demonstrated that passive sniffing fails on a switched LAN. This creates a false sense of confidentiality: "we're behind a switch, therefore isolated." Section 6.2 broke that assumption with 40 seconds of ARP spoofing.

The correct mental model: switches provide **efficiency**, not **security**. Traffic isolation between endpoints on the same broadcast domain requires cryptographic protection at the endpoint level (SSH, TLS, IPsec), not reliance on Layer 2 forwarding behavior.

Defenses that raise the cost of ARP spoofing (Dynamic ARP Inspection, DHCP Snooping, 802.1X) are useful but do not close the gap — they only shift it. Any attacker with control of a compromised endpoint on the same broadcast domain, or a rogue access point, can still perform the attack.

### 9.3 Fixing One CWE Can Expose Another

Enabling SSH on Cisco IOS 15.2 closes CWE-319 and opens CWE-327 in the same configuration change. The router now encrypts credentials, but only with SHA-1 and 3DES-era algorithms.

The typical portfolio narrative — "vulnerability found, fix applied, closed" — hides this pattern. Real remediation is layered:
- **Immediate fix** stops the demonstrable attack.
- **Residual analysis** identifies what the fix does not cover.
- **Roadmap items** address the residual weakness with longer timelines (IOS upgrade, hardware refresh, architectural changes like jump hosts).

Writeups that treat security as binary states — "vulnerable" vs "fixed" — teach the wrong lesson. Security posture is a gradient. Every fix has residuals.

### 9.4 Monolithic Frameworks Fail Silently

Bettercap consolidates ARP spoofing and packet capture into a single tool with an interactive shell. When it works, it is faster than manual chains. In this lab, its `net.sniff` module silently produced no output despite correct configuration, correct ARP poisoning, and traffic verified to route through the attacker.

The failure was not detectable from bettercap's own console. It required an external tool (`tcpdump`) to prove that traffic was flowing but bettercap wasn't seeing it.

Two takeaways:
- **When a tool fails silently, verify at a lower layer.** In this case, `tcpdump` at the OS level confirmed the packet path; bettercap's abstraction was the failure point.
- **Prefer composable tools over integrated frameworks for critical evidence gathering.** `arpspoof + tcpdump + tshark` is three tools instead of one, but each has a narrow contract and clear failure modes.

Convenience and reliability are often in tension. For a lab writeup where evidence must be reproducible, reliability wins.

### 9.5 Encryption Does Not Equal Anonymity

Section 8.4 covered the metadata that SSH exposes: server banner, algorithm negotiation, connection timing, packet sizes. A passive observer on the management LAN learns:
- Which vendor and version of network device the administrator manages.
- Which SSH client the administrator uses.
- When administrators are active, and for how long.
- Approximate command volume (from packet size distribution).

These do not compromise the current session, but they enable **targeted reconnaissance** for future attacks. An attacker who learns that R1 runs IOS 15.2 can search CVE databases for exploitation techniques specific to that image; the attacker who learns that administrators' active hours are 09:00-17:00 UTC+7 can time attacks accordingly.

Defense against metadata leakage requires tools SSH itself does not provide: jump hosts, VPN wrapping, out-of-band management networks. These are not CWE-319 controls. They are what a mature posture layers on top after CWE-319 is closed.

### 9.6 What This Lab Cannot Show

An honest writeup states its limitations:

- **Windows Firewall is disabled** on the victim. In a real environment, host firewall rules can restrict which endpoints can initiate connections, complicating the attacker's foothold.
- **No IDS/IPS in the lab.** A production environment likely has network sensors that would flag ARP anomalies (duplicate IP-to-MAC mappings) or unusual traffic patterns.
- **No DAI or DHCP Snooping** on Switch1. Modern managed switches with these features would make the ARP spoofing significantly harder.
- **Attacker has physical LAN access.** The lab assumes the attacker is already on the management broadcast domain. In a segmented environment with proper VLAN isolation, that assumption itself is non-trivial to satisfy.
- **No detection or response phase.** This writeup covers offense and hardening but not blue-team-side detection of the ARP spoofing or credential theft in progress.

The lab demonstrates a specific technical scenario. Real environments have compounding factors — some make the attack harder, some make it easier — that are outside this scope.

---

## 10. References

### Standards and Vulnerability Classifications

- MITRE. *CWE-319: Cleartext Transmission of Sensitive Information.* https://cwe.mitre.org/data/definitions/319.html
- MITRE. *CWE-327: Use of a Broken or Risky Cryptographic Algorithm.* https://cwe.mitre.org/data/definitions/327.html
- MITRE. *CWE-940: Improper Verification of Source of a Communication Channel.* https://cwe.mitre.org/data/definitions/940.html
- FIRST.org. *Common Vulnerability Scoring System v3.1: Specification Document.* https://www.first.org/cvss/v3.1/specification-document
- IETF. RFC 854 — *Telnet Protocol Specification.* 1983.
- IETF. RFC 4251 — *The Secure Shell (SSH) Protocol Architecture.* 2006.
- IETF. RFC 4344 — *The Secure Shell (SSH) Transport Layer Encryption Modes.* 2006.
- IETF. RFC 8221 — *Cryptographic Algorithm Implementation Requirements for ESP and AH.* 2017.
- NIST. Special Publication 800-131A Rev. 2 — *Transitioning the Use of Cryptographic Algorithms and Key Lengths.* 2019.

### Cisco Documentation

- Cisco Systems. *Configuring Secure Shell.* Cisco IOS Security Configuration Guide.
- Cisco Systems. *Cisco IOS Release 15.2M&T End-of-Sale and End-of-Life Announcement.*

### Tools

- Nmap Project. https://nmap.org
- dsniff (arpspoof). https://www.monkey.org/~dugsong/dsniff/
- bettercap. https://www.bettercap.org
- Wireshark / tshark. https://www.wireshark.org
- SecureCRT. https://www.vandyke.com/products/securecrt/
- GNS3. https://www.gns3.com
- Oracle VM VirtualBox. https://www.virtualbox.org

### Related Reading

- Ornaghi, A. and Valleri, M. *Man in the middle attacks Demos.* Blackhat 2003.
- Leurent, G. and Peyrin, T. *SHA-1 is a Shambles: First Chosen-Prefix Collision on SHA-1 and Application to the PGP Web of Trust.* USENIX Security 2020.
- Bhargavan, K. and Leurent, G. *On the Practical (In-)Security of 64-bit Block Ciphers: Collision Attacks on HTTP over TLS and OpenVPN (Sweet32).* ACM CCS 2016.

---

## License

MIT