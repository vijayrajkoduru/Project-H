# Red-Team / Pentest Home Lab — Master Build Plan

> Self-contained, isolated learning lab. Every target is intentionally-vulnerable
> or learner-owned, on an air-gapped virtual network. LAB ONLY — see Section 7.

## 1. Overview

A complete, self-contained red-team/purple-team home lab on VirtualBox, starting
from a Kali VM you already have. Everything lives behind a hard structural
air-gap: the attack/target plane is a VirtualBox **Internal Network** (`redlab`,
`10.10.10.0/24`) with no route to your physical LAN or the internet; a pfSense VM
is the only (default-OFF) gateway; the host touches the lab only through a
separate **Host-Only** management network. On that isolated plane you stand up a
small Active Directory forest (DC + 1-2 workstations), a tier of
intentionally-vulnerable targets (Metasploitable, DVWA/Juice Shop, GOAD,
boot2root boxes, mobile apps), and a blue-team SIEM (Wazuh or Security Onion)
with full endpoint telemetry. You walk the entire MITRE ATT&CK kill chain
(recon -> exfil) against those targets, watch every technique fire as a detection
on the SIEM, write Sigma detections to close the gaps, and produce a professional
purple-team report — all reversible via per-VM snapshots, all provably contained
by network *type*, not just firewall rules. Destructive end-states (ransomware,
real exfil, DoS, log-wiping) are **emulated only** with benign atomic tests and
canary data on snapshotted throwaway hosts.

## 2. Network / Topology

```
HOST LAPTOP (16 GB min / 32 GB ideal, SSD) — physical NIC NEVER bridged in
   |
   |  mgmt-hostonly (Host-Only vboxnet0) 192.168.56.0/24  — SSH/RDP/SIEM from host
   |
 KALI (attacker)  NIC1 mgmt .56.10   NIC2 attack 10.10.10.5
   |
 ========= redlab-internal (VirtualBox INTERNAL NETWORK) 10.10.10.0/24 =========
 =============== AIR-GAPPED ATTACK PLANE — no host, no internet ================
   pfSense .1 | DC01 .10 (AD+DNS+CS) | WKSTN01 .21 | WKSTN02 .22 |
   SIEM .15 (Wazuh/Sec.Onion) | Targets: MS2/MS3, DVWA/Juice, GOAD, b2r | INetSim .40
   |
 pfSense WAN NIC (CABLE DISCONNECTED BY DEFAULT) -> NAT Network labwan 10.0.99.0/24
   (OPTIONAL/DISABLED — open ONLY to patch, then close)

AIR-GAP RULE: targets get ONLY a redlab NIC. No bridged adapter anywhere, ever.
```

Recommended IP map: pfSense `.1`, DC01 `.10`, SIEM `.15`, WKSTN01 `.21`,
WKSTN02 `.22`, Linux victim `.30`, INetSim `.40`, Kali attack `.5`.

## 3. Phased Build Order (start from Kali-in-VirtualBox; usable after Phase 4)

- **Phase 0 — Host prep & VirtualBox baseline** (30-45 min): BIOS VT-x/AMD-V on;
  install Extension Pack; create Host-Only `vboxnet0` (192.168.56.0/24), Internal
  `redlab`, NAT Network `labwan` (10.0.99.0/24). RAM budget ~13 GB on a 16 GB host.
- **Phase 1 — pfSense gatekeeper** (1-1.5 hr): 1 vCPU/1 GB/8 GB, FreeBSD type.
  LAN -> `redlab` (`10.10.10.1/24`, DHCP .50-200, DNS Resolver). WAN -> `labwan`
  with **Cable Connected UNCHECKED**. LAN->WAN default block. Promisc Deny.
- **Phase 2 — Kali dual-homing** (1 hr): NIC1 Host-Only `.56.10` (mgmt),
  NIC2 Internal `redlab` `.5` (attack), DNS = DC `.10`. Verify tooling present.
- **Phase 3 — Active Directory skeleton** (3-4 hr): DC01 Win2022, single NIC on
  `redlab` `.10`, DNS 127.0.0.1, promote forest `redlab.local`. Seed deliberately
  weak objects for the curriculum (SPN/Kerberoast, AS-REP, ACL path, delegation,
  vulnerable cert template). WKSTN01/02 Win11 domain-joined, DNS = DC.
- **Phase 4 — Vulnerable target tiers** (2-8 hr, progressive — don't install all):
  1. Metasploitable 2 (instant tool-fluency wins) 2. Web tier (DVWA, Juice Shop,
  bWAPP, Mutillidae, WebGoat in Docker) 3. Metasploitable 3 (optional)
  4. GOAD / GOAD-Light (flagship AD; one-time internet window for provisioning,
  then detach) 5. Vulnhub boot2root (Kioptrix, Stapler, Brainpan) 6. Mobile
  (InsecureBankv2, DIVA on an emulator). Snapshot `clean` on each.
- **Phase 5 — Blue-team stack & telemetry** (3-5 hr): Wazuh or Security Onion
  SIEM `.15`; Sysmon (SwiftOnSecurity + Olaf Hartong configs); Windows advanced
  audit (4688 cmdline, 4768/4769/4771 Kerberos, 4662 DCSync, PowerShell 4103/4104);
  Linux auditd + Laurel + Wazuh agent; INetSim `.40` for in-lab DNS/C2 sink.
- **Phase 6 — Snapshot baseline & one-click reset** (45 min): snapshot `clean-os`,
  `domain-joined-baseline`, `mid-exercise`. Reset script restores **DC first**.
- **Phase 7 — Isolation proof gate** (15 min, run BEFORE any offensive work and
  after every network change): from each target `ping 8.8.8.8` and `curl
  example.com` must BOTH FAIL; Kali has no WAN default route; host cannot route to
  `10.10.10.0/24`. Record in a ROE logbook. **If you can't prove the air-gap, STOP.**

```bash
# reset_lab.sh — restore the whole range to clean baseline (DC FIRST)
SNAP="domain-joined-baseline"
for VM in DC01 WKSTN01 WKSTN02 SIEM MS2 lab_web Kali pfSense; do
  VBoxManage controlvm "$VM" poweroff 2>/dev/null
done
VBoxManage snapshot DC01 restore "$SNAP"
for VM in WKSTN01 WKSTN02 SIEM MS2 lab_web Kali pfSense; do
  VBoxManage snapshot "$VM" restore "$SNAP"
done
echo "Reset done. Power on: pfSense -> DC01 -> workstations -> SIEM -> targets -> Kali."
```

## 4. ATT&CK Attack-Chain Practice Path (manual, recon -> exfil)

Walk these 13 tactics in kill-chain order against the lab targets. Power on only
the VMs a phase needs. Snapshot before destructive-emulation phases; revert after.

| # | Tactic | Technique | Target | Detection artifact |
|---|--------|-----------|--------|--------------------|
| 1 | Reconnaissance | T1595/T1046 | subnet | IDS port-scan sigs |
| 2 | Initial Access | T1190/T1078 | DVWA / MS2 | WAF spike, shell from web svc |
| 3 | Execution | T1059 | foothold/WKSTN | 4104 ScriptBlock |
| 4 | Persistence | T1053/T1547 | foothold | 4698 task, Sysmon 13 Run key |
| 5 | Priv Esc | T1068/T1548 | Linux+Win | unexpected SYSTEM/root child |
| 6 | Defense Evasion | T1562/T1070/T1027 | WKSTN (emulate-only) | 1102 log cleared |
| 7 | Credential Access | T1558/T1003/T1110 | GOAD/DC | 4769 RC4, LSASS access |
| 8 | Discovery | T1087/T1018 | domain | LDAP spikes, SharpHound sigs |
| 9 | Lateral Movement | T1021/T1550 | WKSTN->DC | 4624 type-3 NTLM, 7045 |
| 10 | Collection | T1005/T1039 | DC/WKSTN | mass file reads (canary decoys) |
| 11 | C2 | T1071/T1573 | foothold->Kali | beacon jitter, rare-TLS |
| 12 | Exfiltration | T1041/T1048 | foothold->collector | outbound spike, DNS entropy |
| 13 | Impact | T1486/T1490/T1499 | throwaway snapshot | mass rename/entropy (benign sim) |

**Manual pivoting only — no automated cross-tool exploit chaining. This is a
learning curriculum, not a weaponized auto-exploit pipeline.** Reset snapshots after.

## 5. Blue-Team / Detection Loop

Loop: **instrument -> centralize -> emit -> detect -> measure -> report.** Attack,
then immediately pivot to the SIEM to see what fired.

Starter Sigma detections (each tied to a chain step): Kerberoast (4769 RC4 from
non-DC), AS-REP (4768 no-preauth), DCSync (4662 replication GUIDs from non-DC),
LSASS dump (Sysmon 10 GrantedAccess 0x1010/0x1410), LLMNR poison (Sysmon 3 to
5355/137), PtH lateral (4624 type-3 NTLM + 7045), Golden/Silver ticket (4769
impossible lifetime), malicious PowerShell (4104 IEX/DownloadString), Run-key
persistence (Sysmon 13). Unit-test each with Atomic Red Team; measure MTTD; tune
FPs against benign admin activity; score **Logged vs Alerted vs Missed**
separately. Visualize with ATT&CK Navigator / DeTT&CT / VECTR. Report to NIST
SP 800-115 + a house PDF standard (exec summary, coverage heat-map, per-technique
results, gaps, metrics, appendix).

## 6. Learning Roadmap (master in order)

1. **VirtualBox networking & isolation** (do FIRST — the safety foundation).
   Pass the Phase 7 air-gap proof before anything offensive.
2. **Linux service exploitation workflow** on Metasploitable 2 — Metasploit
   Unleashed (free), TryHackMe Complete Beginner.
3. **Web app security (OWASP Top 10)** — DVWA, Juice Shop, PortSwigger Web
   Security Academy (free).
4. **Linux privesc & boot2root** manual-only (OSCP-style) — GTFOBins, Vulnhub, HTB.
5. **Active Directory attacks** on GOAD — TryHackMe "Attacking AD", SpecterOps blog.
6. **Lateral movement & pivoting** — NetExec/Impacket, chisel/ligolo-ng.
7. **Blue-team / detection engineering** (parallel from Phase 5) — SigmaHQ,
   Atomic Red Team, MITRE ATT&CK, Wazuh/Security Onion docs.
8. **Adversary emulation** — Caldera training.
9. **Mobile (optional)** — OWASP MASVS/MASTG, InsecureBankv2, DIVA.
10. **Reporting & methodology** (continuous) — NIST SP 800-115; write a real
    report every range day.

**Milestone:** once you can solo a Vulnhub box manual-only AND detect every
technique you ran on the SIEM, you've closed the loop the lab teaches.

## 7. LAB-ONLY Containment / Safety Boundary (non-negotiable)

1. **NEVER attach a Bridged adapter to any lab VM** — it silently puts vulnerable
   targets on your real LAN/internet. The single most dangerous, most common
   fatal mistake. Targets use Internal `redlab` or Host-Only only.
2. **Targets get ONE NIC, on `redlab`.** Only Kali is dual-homed; only pfSense
   touches WAN.
3. **Internet only via pfSense WAN, default OFF.** Open deliberately to patch/
   provision, watch the firewall log, then detach and re-run the air-gap proof.
4. **DNS/C2 stay in-lab** (DC + INetSim sink). NTP from an in-lab source.
5. **Air-gap proof gate before any offensive action.** If you can't prove it, stop.
6. **Promiscuous mode = Deny** except Kali's attack NIC when sniffing is needed.
7. **Snapshot + restore after any destructive technique** (DC first).
8. **Non-destructive contract (emulate-only):** ransomware/DoS/real-exfil/
   surviving-persistence are emulated with benign atomic tests + labeled canary
   data on throwaway snapshots. EDR-disable / log-wipe = detection objectives only.
9. **Lab-only throwaway credentials.** Never reuse real personal/work secrets.
10. **Scope = the lab VMs only.** Written ROE: in-scope = `10.10.10.0/24` +
    `192.168.56.0/24`. Zero real third parties, zero phishing of non-consenting
    people, zero scanning outside the subnet. Never aim lab tools at public IPs.
11. **Host hygiene.** Disable shared folders/clipboard between targets and host.
    Nothing exploitable leaves the lab.
12. **Eval-ISO upkeep.** Track Server 2022 (180-day) / Win10-11 (90-day) rearm dates.
