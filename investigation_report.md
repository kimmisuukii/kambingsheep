# Investigation Report: kambingsheep Repository

## Overview

This repository contains a collection of offensive security / post-exploitation tools
bundled under anatomy-themed names. The README includes a disclaimer stating the contents
are for educational malware analysis purposes.

---

## File Inventory

| Filename | True Identity | Type | Purpose |
|---|---|---|---|
| `Brainstemo` | **PsExec** (Sysinternals) | PE32+ x64 Windows executable | Remote process execution via SMB |
| `BrocaArea` | **adPEAS** (`Invoke-adPEAS`) | PowerShell script | Active Directory enumeration & privilege escalation mapping |
| `Cerebrum` | **Invoke-WMIExec** | PowerShell script | Remote command execution via WMI/DCOM using pass-the-hash |
| `Neurotransmitter` | **Mimikatz** | PE32+ x64 Windows executable | Credential dumping / LSASS memory extraction |

---

## Detailed Component Analysis

### 1. Brainstemo — PsExec (Sysinternals)

**Identity confirmed by:** embedded Sysinternals EULA, usage strings (`psexec \\computer ...`), service name references.

- Legitimate Microsoft/Sysinternals remote administration tool
- Executes processes on remote systems over SMB (TCP 445) using named pipe `\pipe\psexesvc`
- Commonly used for lateral movement: `psexec \\<target> -u <user> -p <pass> cmd.exe`
- Requires valid credentials or an established session (pass-the-hash via Impacket variant, or existing admin share access)
- **Detection:** Windows Event ID 7045 (service install), Sysmon Event ID 1, network traffic to port 445, named pipe `PSEXESVC`

### 2. BrocaArea — adPEAS (`Invoke-Broca` / `Invoke-adPEAS`)

**Identity confirmed by:** function name `Invoke-adPEAS`, embedded PowerView module, module names matching public adPEAS project.

A comprehensive Active Directory reconnaissance framework. Key capabilities:

- **Domain enumeration** (`Get-adPEASDomain`): DCs, password policy, Kerberos policy, forest trusts, sites/subnets
- **Rights analysis** (`Get-adPEASRights`): DCSync rights, LAPS read access, NetLogon write, add-computer permissions
- **GPO analysis** (`Get-adPEASGPO`): local group membership via Group Policy
- **ADCS enumeration** (`Get-adPEASADCS`): certificate authority discovery, misconfigured templates (ESC1–ESC8 attack paths)
- **Credential exposure** (`Get-adPEASCreds`): ASREPRoastable accounts, Kerberoastable SPNs, gMSA passwords, LAPS, credentials in scripts
- **Delegation paths** (`Get-adPEASDelegation`): unconstrained, constrained, and resource-based constrained delegation
- **Account auditing** (`Get-adPEASAccounts`): privileged users/groups, stale accounts, fine-grained password policies
- **Computer discovery** (`Get-adPEASComputer`): DCs, CAs, Exchange servers, outdated OS versions
- **BloodHound ingestion** (`Get-adPEASBloodhound`): SharpHound collection for attack path graphing

**Detection:** Large LDAP query volume, Kerberos TGS requests for many SPNs (Kerberoasting), AS-REQ without pre-auth (ASREPRoast), ADCS template enumeration queries.

### 3. Cerebrum — Invoke-WMIExec

**Identity confirmed by:** function signature `Invoke-LargeBrain` (renamed from `Invoke-WMIExec`), RPC packet construction functions, WMI/DCOM interaction patterns.

A pure-PowerShell implementation of WMI-based lateral movement:

- Performs **pass-the-hash** authentication using raw NTLM hashes (no plaintext password needed)
- Connects to target port 135 (RPC endpoint mapper), then dynamic WMI port
- Authenticates via manually crafted NTLMSSP packets over raw TCP sockets
- Creates a remote `Win32_Process` instance via DCOM to execute arbitrary commands
- **Stealth advantage:** operates entirely from PowerShell memory without dropping files; bypasses tools that only monitor WMI cmdlets by using raw socket RPC

**Detection:** RPC port 135 + dynamic WMI port connections, NTLMSSP negotiation on raw sockets, `Win32_Process Create` WMI events (Event ID 4688/Sysmon 1 on target), unusual PowerShell network activity.

### 4. Neurotransmitter — Mimikatz

**Identity confirmed by:** strings `mimikatz`, `benjamin@gentilkiwi.com`, `http://blog.gentilkiwi.com/mimikatz`, internal module name `kiwi`.

The well-known credential harvesting tool by Benjamin Delpy:

- **sekurlsa::logonpasswords** — dumps plaintext passwords and NTLM hashes from LSASS memory
- **lsadump::dcsync** — simulates a domain controller replication request to pull password hashes without touching LSASS on a DC
- **lsadump::sam** — dumps local SAM database hashes
- **kerberos::golden / silver** — forges Kerberos tickets
- **token::elevate / impersonate** — token manipulation for privilege escalation
- Requires `SeDebugPrivilege` or SYSTEM-level access; commonly paired with a privilege escalation step

**Detection:** LSASS memory reads (Sysmon Event ID 10), Windows Defender / AV signatures, `sekurlsa` / `lsadump` keywords in process memory, Event ID 4662 (DCSync — Directory Service replication), credential access alerts.

---

## Attack Chain

These four tools form a coherent post-exploitation kill chain:

```
1. [Reconnaissance]
   BrocaArea (adPEAS)
   └── Map AD environment, find privilege escalation paths,
       identify Kerberoastable accounts, delegation misconfigs, ADCS vulns

2. [Credential Harvesting]
   Neurotransmitter (Mimikatz)
   └── Dump LSASS for NTLM hashes / plaintext creds
       OR DCSync to pull domain hashes remotely

3. [Lateral Movement — Option A]
   Cerebrum (Invoke-WMIExec)
   └── Pass-the-hash via WMI/DCOM to execute commands on remote hosts
       (fileless, raw socket NTLMSSP — no SMB required)

4. [Lateral Movement — Option B]
   Brainstemo (PsExec)
   └── Remote interactive shell or command execution via SMB
       (requires valid session or credentials)
```

---

## Indicators of Compromise (IOCs)

| Indicator | Tool | Notes |
|---|---|---|
| Named pipe `\pipe\PSEXESVC` | Brainstemo/PsExec | Created on target during execution |
| Windows service `PSEXESVC` | Brainstemo/PsExec | Installed transiently; Event ID 7045 |
| LSASS memory read by non-system process | Neurotransmitter/Mimikatz | Sysmon Event ID 10 |
| String `mimikatz` in process memory | Neurotransmitter/Mimikatz | AV/EDR detection |
| AD replication rights from non-DC | Neurotransmitter/Mimikatz | DCSync; Event ID 4662 |
| Large LDAP query bursts from workstation | BrocaArea/adPEAS | Reconnaissance |
| Kerberos TGS requests for many SPNs | BrocaArea/adPEAS | Kerberoasting |
| Raw TCP to port 135 + WMI dynamic port from PowerShell | Cerebrum/WMIExec | Unusual for user workstations |
| `Win32_Process Create` WMI events | Cerebrum/WMIExec | Event ID 4688 on target |

---

## Summary

The `kambingsheep` repository is an educational malware analysis collection containing a
complete Active Directory attack toolkit: reconnaissance (adPEAS), credential dumping
(Mimikatz), and two lateral movement methods (WMIExec pass-the-hash and PsExec). The
tools are renamed with anatomy-themed aliases but are otherwise unmodified from their
publicly known originals. This collection is consistent with post-exploitation activity
targeting Windows Active Directory environments.
