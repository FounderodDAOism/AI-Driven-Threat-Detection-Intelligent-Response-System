"""
counterfactual.py — Response scoring engine with step-by-step playbooks,
MITRE D3FEND mapping, and dynamic action selection per attack profile.

v2 changes
----------
* 18 ResponseActions (was 8) covering new attack patterns
* Each action is tagged with attack_profiles so the selector can surface
  only the actions relevant to the specific threat detected
* _infer_attack_profile() maps (mitre_tactic, shap_features, severity) to
  one or more profile tags — no action is universally shown to every finding
* PlaybookStep gains a `why` field explaining the reasoning behind the step
* score_actions() now uses profile-weighted scoring instead of a flat penalty
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional
from engines.models import Finding


# ─────────────────────────────────────────────────────────────────────────────
# Attack profiles — used to match findings to relevant actions
# ─────────────────────────────────────────────────────────────────────────────
PROFILES = {
    "brute_force",          # repeated failed logins, same IP
    "credential_theft",     # successful login after failures / priv-esc
    "port_scan",            # port_scan_count > 0
    "lateral_movement",     # multiple agents, lateral_movement_count > 0
    "persistence",          # new_file, config_change, process_spawn
    "c2_beaconing",         # outbound_connection + dns_query elevated
    "exfiltration",         # exfil_volume_mb elevated
    "privilege_escalation", # privilege_esc_count > 0
    "ransomware",           # new_file + deleted_file + config_change together
    "insider_threat",       # successful login, single IP, low failed_login
    "web_attack",           # specific rule IDs (handled via tactic mapping)
    "dns_tunnelling",       # dns_query_count very high relative to connections
    "supply_chain",         # process_spawn with no login / new_file anomaly
    "general",              # fallback — shown when nothing else matches
}


# ─────────────────────────────────────────────────────────────────────────────
# Data classes
# ─────────────────────────────────────────────────────────────────────────────
@dataclass
class PlaybookStep:
    step: int
    instruction: str
    why: str                        # plain-English reason for this step
    command: Optional[str] = None   # short shell/CLI command if applicable


@dataclass
class ResponseAction:
    name: str
    description: str
    tactics: list[str]              # MITRE ATT&CK tactics addressed
    attack_profiles: list[str]      # profile tags for dynamic selection
    d3fend_technique: str           # MITRE D3FEND technique ID + name
    risk_reduction: float           # 0.0 – 1.0
    collateral_impact: float        # 0.0 – 1.0  (lower is better)
    reversibility: float            # 0.0 – 1.0  (higher = more reversible)
    playbook: list[PlaybookStep] = field(default_factory=list)
    score: float = 0.0              # computed at runtime


# ─────────────────────────────────────────────────────────────────────────────
# Action catalog  (18 actions)
# ─────────────────────────────────────────────────────────────────────────────
ACTION_CATALOG: list[ResponseAction] = [

    # ── 1. Block source IP ────────────────────────────────────────────────────
    ResponseAction(
        name="Block source IP at firewall",
        description="Drop all inbound traffic from the attacking IP immediately at the perimeter.",
        tactics=["Initial Access", "Credential Access", "Reconnaissance"],
        attack_profiles=["brute_force", "port_scan", "web_attack", "general"],
        d3fend_technique="D3-NTF: Network Traffic Filtering",
        risk_reduction=0.85,
        collateral_impact=0.2,
        reversibility=0.9,
        playbook=[
            PlaybookStep(1, "Confirm the source IP from the finding summary.",
                         "Targeting the wrong IP is worse than doing nothing — verify first."),
            PlaybookStep(2, "Insert a DROP rule ahead of ACCEPT rules.",
                         "Placing it at the top of INPUT ensures it fires before any ACCEPT rules.",
                         "iptables -I INPUT -s {src_ip} -j DROP"),
            PlaybookStep(3, "Persist the rule so it survives a reboot.",
                         "A temporary block that disappears after a restart gives false confidence.",
                         "iptables-save > /etc/iptables/rules.v4"),
            PlaybookStep(4, "Verify the rule is in place.",
                         "Confirm the rule is listed and in the correct position.",
                         "iptables -L INPUT -n --line-numbers | grep {src_ip}"),
            PlaybookStep(5, "Add the IP to your threat intel blocklist for future reference.",
                         "Keeps institutional memory of blocked actors across firewall rebuilds."),
        ],
    ),

    # ── 2. Isolate host ───────────────────────────────────────────────────────
    ResponseAction(
        name="Network-isolate compromised host",
        description="Sever the affected host from all network segments to stop lateral movement and exfiltration.",
        tactics=["Lateral Movement", "Exfiltration", "Persistence", "Command and Control"],
        attack_profiles=["lateral_movement", "exfiltration", "c2_beaconing", "ransomware"],
        d3fend_technique="D3-NI: Network Isolation",
        risk_reduction=0.95,
        collateral_impact=0.8,
        reversibility=0.6,
        playbook=[
            PlaybookStep(1, "Confirm the agent hostname and network interface.",
                         "Isolating the wrong host causes unnecessary downtime."),
            PlaybookStep(2, "Bring down the primary network interface.",
                         "This immediately stops all network communication from the host.",
                         "ip link set {agent_iface} down"),
            PlaybookStep(3, "If virtualised, migrate the VM NIC to an isolated VLAN via the hypervisor console.",
                         "A VLAN-level isolation is harder for the attacker to bypass than an OS-level change."),
            PlaybookStep(4, "Confirm no external connectivity remains.",
                         "The ping should time out — any response means isolation is incomplete.",
                         "ping -c 2 8.8.8.8  # expect 100% packet loss"),
            PlaybookStep(5, "Preserve a full memory dump before remediation.",
                         "Volatile memory contains running processes, decrypted keys, and C2 channels.",
                         "avml /mnt/forensics/{agent_name}_mem.lime"),
        ],
    ),

    # ── 3. Force password reset ───────────────────────────────────────────────
    ResponseAction(
        name="Force password reset for affected accounts",
        description="Expire credentials for every account observed in brute-force or login alerts.",
        tactics=["Credential Access", "Initial Access"],
        attack_profiles=["brute_force", "credential_theft", "insider_threat"],
        d3fend_technique="D3-CH: Credential Hardening",
        risk_reduction=0.75,
        collateral_impact=0.3,
        reversibility=1.0,
        playbook=[
            PlaybookStep(1, "Extract affected usernames from the alert log.",
                         "The Wazuh alert's `data.srcuser` or `data.dstuser` fields carry the account name."),
            PlaybookStep(2, "Force immediate password expiry.",
                         "The user will be prompted to set a new password on next login.",
                         "passwd --expire {username}"),
            PlaybookStep(3, "If breach is confirmed, lock the account temporarily.",
                         "A locked account cannot authenticate even with a valid password.",
                         "usermod -L {username}"),
            PlaybookStep(4, "Invalidate all active SSH keys for the account.",
                         "Stolen keys bypass password resets entirely.",
                         "echo '' > /home/{username}/.ssh/authorized_keys"),
            PlaybookStep(5, "Notify the user via an out-of-band channel (phone or secondary email).",
                         "Email to the compromised account may also be under attacker control."),
        ],
    ),

    # ── 4. Revoke active sessions ─────────────────────────────────────────────
    ResponseAction(
        name="Revoke all active sessions",
        description="Kill every active session for compromised accounts across all hosts.",
        tactics=["Credential Access", "Lateral Movement", "Persistence"],
        attack_profiles=["credential_theft", "lateral_movement", "insider_threat"],
        d3fend_technique="D3-SJA: Session Revocation",
        risk_reduction=0.80,
        collateral_impact=0.35,
        reversibility=0.9,
        playbook=[
            PlaybookStep(1, "List all active sessions for the target account.",
                         "Understand the blast radius before revoking — some sessions may be legitimate.",
                         "who | grep {username}"),
            PlaybookStep(2, "Send SIGKILL to all processes owned by the user.",
                         "SIGKILL cannot be caught or ignored — the session will terminate immediately.",
                         "pkill -KILL -u {username}"),
            PlaybookStep(3, "Revoke SSH authorized keys.",
                         "Active SSH agent forwarding means a running session can spawn new ones.",
                         "echo '' > /home/{username}/.ssh/authorized_keys"),
            PlaybookStep(4, "If Kerberos is in use, purge the ticket cache.",
                         "Valid Kerberos tickets survive password resets for their remaining lifetime.",
                         "kdestroy -A  # run on affected host as root"),
            PlaybookStep(5, "Confirm no sessions remain.",
                         "Any remaining session is evidence of a persistence mechanism.",
                         "who | grep {username}  # should return empty"),
        ],
    ),

    # ── 5. Kill suspicious process ────────────────────────────────────────────
    ResponseAction(
        name="Terminate malicious process",
        description="Stop the process responsible for malicious activity and capture its state for forensics.",
        tactics=["Execution", "Privilege Escalation", "Persistence", "Defense Evasion"],
        attack_profiles=["persistence", "privilege_escalation", "c2_beaconing", "supply_chain"],
        d3fend_technique="D3-PT: Process Termination",
        risk_reduction=0.70,
        collateral_impact=0.4,
        reversibility=0.8,
        playbook=[
            PlaybookStep(1, "Capture the full process tree before killing anything.",
                         "Child processes may re-spawn the parent; you need to kill the whole tree.",
                         "ps auxf | grep -A 5 {pid}"),
            PlaybookStep(2, "Dump the process memory for forensics.",
                         "The in-memory payload may not exist on disk — capture it before termination.",
                         "gcore -o /mnt/forensics/proc_{pid}.core {pid}"),
            PlaybookStep(3, "Terminate the process.",
                         "SIGKILL cannot be caught — use it if SIGTERM is ignored.",
                         "kill -9 {pid}"),
            PlaybookStep(4, "Kill child processes if any remain.",
                         "Orphaned children can continue the attack even after the parent is dead.",
                         "pkill -9 -P {pid}"),
            PlaybookStep(5, "Check the process no longer appears and monitor for respawn.",
                         "A process that re-appears 10 seconds later indicates a watchdog or cron-based persistence.",
                         "watch -n 5 'ps aux | grep {pid}'"),
        ],
    ),

    # ── 6. Quarantine file ────────────────────────────────────────────────────
    ResponseAction(
        name="Quarantine suspicious file",
        description="Move a dropped or modified file to an isolated directory and strip execute permissions.",
        tactics=["Execution", "Persistence", "Defense Evasion"],
        attack_profiles=["persistence", "ransomware", "supply_chain"],
        d3fend_technique="D3-EI: Executable Isolation",
        risk_reduction=0.65,
        collateral_impact=0.2,
        reversibility=0.95,
        playbook=[
            PlaybookStep(1, "Identify the exact file path from the Wazuh alert.",
                         "The `syscheck` section of the alert carries the full path."),
            PlaybookStep(2, "Calculate and record the file hash before touching it.",
                         "The hash is your evidence — preserve it for the incident report.",
                         "sha256sum {filepath}"),
            PlaybookStep(3, "Copy the file to the quarantine directory with preserved timestamps.",
                         "The -p flag preserves mtime/atime, which matter for timeline reconstruction.",
                         "cp -p {filepath} /var/quarantine/$(date +%Y%m%d_%H%M%S)_$(basename {filepath})"),
            PlaybookStep(4, "Strip all permissions from the original.",
                         "chmod 000 prevents execution, reading, or writing by any user including root (via DAC).",
                         "chmod 000 {filepath}"),
            PlaybookStep(5, "Submit the hash to VirusTotal and your EDR platform.",
                         "External reputation checks confirm whether this is a known malware family."),
        ],
    ),

    # ── 7. Enable enhanced logging ────────────────────────────────────────────
    ResponseAction(
        name="Enable enhanced logging and auditing",
        description="Increase log verbosity and activate audit rules to capture the full attack chain.",
        tactics=["Reconnaissance", "Collection", "Exfiltration", "Defense Evasion"],
        attack_profiles=["general", "port_scan", "insider_threat", "supply_chain"],
        d3fend_technique="D3-NTA: Network Traffic Analysis",
        risk_reduction=0.30,
        collateral_impact=0.1,
        reversibility=1.0,
        playbook=[
            PlaybookStep(1, "Enable auditd if not already running.",
                         "auditd is the kernel-level audit framework — it captures syscalls that Wazuh may miss.",
                         "systemctl enable --now auditd"),
            PlaybookStep(2, "Add rules to capture all exec and file-open syscalls.",
                         "These two syscall families reveal process execution and data access.",
                         "auditctl -a always,exit -F arch=b64 -S execve,open,openat -k malware_hunt"),
            PlaybookStep(3, "Increase Wazuh log level for the affected agent.",
                         "logall captures the raw log line — essential for commands that Wazuh's decoder doesn't parse.",
                         "# In ossec.conf for the agent: <logall>yes</logall>"),
            PlaybookStep(4, "Enable full packet capture on the agent's interface.",
                         "Network forensics requires pcap-level data that Wazuh's flow logs don't provide.",
                         "tcpdump -i {agent_iface} -w /mnt/forensics/{agent_name}_$(date +%s).pcap &"),
            PlaybookStep(5, "Confirm audit events are reaching the SIEM.",
                         "A pipeline break means you are collecting nothing — check before the attack progresses.",
                         "tail -f /var/ossec/logs/alerts/alerts.log | grep audit"),
        ],
    ),

    # ── 8. Deploy honeypot / decoy ────────────────────────────────────────────
    ResponseAction(
        name="Deploy deception endpoint",
        description="Activate a honeypot or decoy credential to detect and track lateral movement attempts.",
        tactics=["Lateral Movement", "Reconnaissance", "Credential Access"],
        attack_profiles=["lateral_movement", "port_scan", "insider_threat"],
        d3fend_technique="D3-DA: Decoy Artifact",
        risk_reduction=0.50,
        collateral_impact=0.05,
        reversibility=1.0,
        playbook=[
            PlaybookStep(1, "Select a deception technology appropriate to the observed tactic.",
                         "A honey-credential works against credential theft; a honey-service works against port scanners."),
            PlaybookStep(2, "Deploy OpenCanary on an unused host in the same subnet.",
                         "Same subnet ensures the attacker reaches it via normal lateral movement paths.",
                         "opencanaryd --start"),
            PlaybookStep(3, "Plant a honey-credential in the compromised host's bash_history.",
                         "The fake credential leads the attacker to the honeypot instead of a real asset.",
                         "echo 'ssh admin@<honeypot_ip>' >> /home/{username}/.bash_history"),
            PlaybookStep(4, "Forward honeypot alerts to Wazuh via syslog.",
                         "Alerts must reach the SIEM to be actionable — a silently-tripped trap is useless.",
                         "# Configure opencanary.conf: logger → syslog → Wazuh agent"),
            PlaybookStep(5, "Monitor for any interaction and correlate with the active investigation.",
                         "A honeypot touch confirms the attacker is still active and reveals their tooling."),
        ],
    ),

    # ── 9. DNS sinkhole ───────────────────────────────────────────────────────
    ResponseAction(
        name="Sinkhole C2 domain via DNS",
        description="Redirect known malicious domains to a sinkhole IP to cut C2 communications and gather IOCs.",
        tactics=["Command and Control", "Exfiltration"],
        attack_profiles=["c2_beaconing", "dns_tunnelling", "exfiltration"],
        d3fend_technique="D3-DNS: DNS Denylisting",
        risk_reduction=0.80,
        collateral_impact=0.15,
        reversibility=0.95,
        playbook=[
            PlaybookStep(1, "Extract the C2 domain from DNS query logs or network captures.",
                         "Wazuh rule 23501+ covers suspicious DNS; check `data.dns.question.name`."),
            PlaybookStep(2, "Add the domain to your internal DNS resolver's RPZ (Response Policy Zone).",
                         "RPZ redirects the domain to your sinkhole IP without changing client resolver config.",
                         "# In named.conf: add zone '{c2_domain}' with CNAME to sinkhole"),
            PlaybookStep(3, "Point the sinkhole IP to a logging HTTP server.",
                         "Connections to the sinkhole reveal which internal hosts are still beaconing.",
                         "python3 -m http.server 80 --bind {sinkhole_ip}  # log incoming connections"),
            PlaybookStep(4, "Add the domain to your perimeter proxy/firewall blocklist as a second layer.",
                         "DNS sinkholing can be bypassed if the malware uses a hardcoded IP — the firewall catches that.",
                         "iptables -I OUTPUT -d {c2_ip} -j DROP"),
            PlaybookStep(5, "Submit the IOC to threat intel platforms (MISP, OpenCTI).",
                         "Sharing the IOC protects other organisations and enriches future detections."),
        ],
    ),

    # ── 10. MFA enforcement ───────────────────────────────────────────────────
    ResponseAction(
        name="Enforce MFA on affected accounts",
        description="Immediately require multi-factor authentication for accounts targeted by credential attacks.",
        tactics=["Credential Access", "Initial Access", "Lateral Movement"],
        attack_profiles=["brute_force", "credential_theft", "insider_threat"],
        d3fend_technique="D3-MFA: Multi-Factor Authentication",
        risk_reduction=0.88,
        collateral_impact=0.25,
        reversibility=0.95,
        playbook=[
            PlaybookStep(1, "Identify all accounts observed in login-related alerts.",
                         "Check both `data.srcuser` and `data.dstuser` — the attacker may have pivoted accounts."),
            PlaybookStep(2, "Enrol the account in TOTP-based MFA (Google Authenticator / FreeOTP).",
                         "TOTP is offline and resilient to network outages — preferred over SMS OTP.",
                         "google-authenticator -t -d -f -r 3 -R 30 -w 3  # run as the target user"),
            PlaybookStep(3, "Update the PAM configuration to require the second factor for SSH.",
                         "Without the PAM change, MFA enrolment has no enforcement effect.",
                         "# /etc/pam.d/sshd: add 'auth required pam_google_authenticator.so'"),
            PlaybookStep(4, "Set AllowGroups in sshd_config to restrict SSH to MFA-enrolled users only.",
                         "Prevents attackers from creating a new account that bypasses MFA.",
                         "# /etc/ssh/sshd_config: ChallengeResponseAuthentication yes"),
            PlaybookStep(5, "Restart sshd and verify MFA prompt appears on next login.",
                         "A failed restart silently leaves the old config in place.",
                         "systemctl restart sshd && ssh -v {username}@localhost"),
        ],
    ),

    # ── 11. Rate-limit / tarpit ───────────────────────────────────────────────
    ResponseAction(
        name="Rate-limit SSH/login attempts",
        description="Use iptables hashlimit or fail2ban to throttle or tarpit brute-force sources.",
        tactics=["Credential Access", "Initial Access"],
        attack_profiles=["brute_force"],
        d3fend_technique="D3-NTF: Network Traffic Filtering",
        risk_reduction=0.70,
        collateral_impact=0.05,
        reversibility=1.0,
        playbook=[
            PlaybookStep(1, "Install fail2ban if not present.",
                         "fail2ban watches log files and calls iptables automatically — no manual IP tracking needed.",
                         "apt-get install -y fail2ban"),
            PlaybookStep(2, "Configure the SSH jail to ban after 5 failures in 10 minutes.",
                         "These thresholds balance catching attackers against locking out careless users.",
                         "# /etc/fail2ban/jail.local:\n# [sshd]\n# maxretry = 5\n# findtime = 600\n# bantime = 3600"),
            PlaybookStep(3, "Alternatively, add a hashlimit iptables rule for immediate effect.",
                         "hashlimit acts at the kernel level — faster than fail2ban's log-polling approach.",
                         "iptables -I INPUT -p tcp --dport 22 -m hashlimit --hashlimit-above 3/min --hashlimit-mode srcip --hashlimit-name ssh_rl -j DROP"),
            PlaybookStep(4, "Verify fail2ban is watching the correct log file.",
                         "Misconfigured log paths mean fail2ban fires on nothing.",
                         "fail2ban-client status sshd"),
            PlaybookStep(5, "Monitor the ban list to detect distributed (multi-IP) attacks.",
                         "A distributed brute force won't be stopped by rate-limiting a single IP.",
                         "fail2ban-client status sshd | grep 'Banned IP'"),
        ],
    ),

    # ── 12. Firewall port lockdown ────────────────────────────────────────────
    ResponseAction(
        name="Lock down scanned ports",
        description="Close or rate-limit ports identified in reconnaissance to reduce the attack surface.",
        tactics=["Reconnaissance", "Initial Access"],
        attack_profiles=["port_scan", "web_attack"],
        d3fend_technique="D3-ACH: Application Configuration Hardening",
        risk_reduction=0.60,
        collateral_impact=0.45,
        reversibility=0.85,
        playbook=[
            PlaybookStep(1, "List the ports targeted in the scan alert.",
                         "Wazuh rule 40101 carries the destination port list in the alert extras."),
            PlaybookStep(2, "For each non-essential port, add a DROP rule.",
                         "Only open ports your services actually need — default-deny is the goal.",
                         "iptables -I INPUT -p tcp --dport {port} -j DROP"),
            PlaybookStep(3, "Move administrative services (SSH, RDP) to non-standard ports.",
                         "Port obfuscation is not security, but it eliminates 95% of automated scans.",
                         "# /etc/ssh/sshd_config: Port 2222  (example)"),
            PlaybookStep(4, "Enable port-knocking for highly sensitive services.",
                         "Port-knocking keeps the port CLOSED until a correct sequence is received.",
                         "# Install knockd: apt-get install knockd"),
            PlaybookStep(5, "Run a scan from outside to confirm the surface is reduced.",
                         "Verify your own posture before declaring the action complete.",
                         "nmap -sV --open {agent_ip}  # run from a trusted external host"),
        ],
    ),

    # ── 13. Disable compromised service / account ─────────────────────────────
    ResponseAction(
        name="Disable compromised service or account",
        description="Stop a service or disable an account that has been leveraged as an entry point.",
        tactics=["Initial Access", "Persistence", "Lateral Movement"],
        attack_profiles=["persistence", "credential_theft", "supply_chain"],
        d3fend_technique="D3-ACH: Application Configuration Hardening",
        risk_reduction=0.75,
        collateral_impact=0.6,
        reversibility=0.85,
        playbook=[
            PlaybookStep(1, "Identify the specific service or account from the alert.",
                         "Disabling the wrong service causes an outage — confirm against the alert's `agent.name` and rule."),
            PlaybookStep(2, "Stop and disable the service.",
                         "Both commands are needed: stop prevents it running now, disable prevents it starting on boot.",
                         "systemctl stop {service} && systemctl disable {service}"),
            PlaybookStep(3, "Lock the associated service account.",
                         "Service accounts often have no MFA and are high-value targets.",
                         "usermod -L -e 1 {service_account}"),
            PlaybookStep(4, "Audit what the service has written to disk since the last clean state.",
                         "The service may have planted persistence mechanisms before you stopped it.",
                         "find /var /tmp /opt -newer /var/log/service_last_clean -type f 2>/dev/null"),
            PlaybookStep(5, "Rebuild the service from a known-good image if backdooring is suspected.",
                         "A compromised service binary cannot be trusted even after stopping it."),
        ],
    ),

    # ── 14. Contain ransomware spread ─────────────────────────────────────────
    ResponseAction(
        name="Contain active ransomware spread",
        description="Emergency steps to halt an in-progress ransomware event: isolate, snapshot, cut SMB shares.",
        tactics=["Execution", "Exfiltration", "Lateral Movement", "Persistence"],
        attack_profiles=["ransomware"],
        d3fend_technique="D3-NI: Network Isolation",
        risk_reduction=0.92,
        collateral_impact=0.9,
        reversibility=0.4,
        playbook=[
            PlaybookStep(1, "IMMEDIATELY take a VSS snapshot of all volumes before encryption completes.",
                         "Ransomware often deletes shadow copies — you have seconds to capture them.",
                         "vssadmin create shadow /for=C:  # Windows; for Linux use LVM snapshot"),
            PlaybookStep(2, "Isolate the host from the network (see Network Isolation action).",
                         "Every second the host remains connected allows more files to encrypt and lateral spread."),
            PlaybookStep(3, "Disable all SMB shares to prevent network drive encryption.",
                         "SMB is the primary lateral spread vector for most ransomware families.",
                         "net share * /delete  # Windows\n# Linux: systemctl stop smbd"),
            PlaybookStep(4, "Identify and kill the ransomware process by its I/O signature.",
                         "High sequential write I/O to many small files is the ransomware write pattern.",
                         "iotop -o -b -n 1 | sort -k4 -rn | head -5"),
            PlaybookStep(5, "Preserve the ransom note and a sample encrypted file for incident response.",
                         "The ransom note and file extension identify the ransomware family, enabling decryptor lookup.",
                         "cp /path/to/RANSOM_NOTE /mnt/forensics/ && cp /path/to/sample.enc /mnt/forensics/"),
        ],
    ),

    # ── 15. Block exfiltration channel ────────────────────────────────────────
    ResponseAction(
        name="Block exfiltration channel",
        description="Cut the specific outbound connection used for data exfiltration (by IP, port, or domain).",
        tactics=["Exfiltration", "Command and Control"],
        attack_profiles=["exfiltration", "c2_beaconing", "dns_tunnelling"],
        d3fend_technique="D3-OTF: Outbound Traffic Filtering",
        risk_reduction=0.82,
        collateral_impact=0.2,
        reversibility=0.9,
        playbook=[
            PlaybookStep(1, "Identify the destination IP/domain and port from network logs.",
                         "Check Wazuh rules 5503+ (outbound) and the pcap captured during enhanced logging."),
            PlaybookStep(2, "Block the specific destination at the perimeter firewall.",
                         "An OUTPUT rule on the host is a fallback — the perimeter block is authoritative.",
                         "iptables -I OUTPUT -d {exfil_dst} -j DROP"),
            PlaybookStep(3, "If DNS-over-HTTPS or tunnelling is suspected, block DoH resolvers.",
                         "DoH bypasses local DNS sinkholing — block the known DoH endpoints explicitly.",
                         "iptables -I OUTPUT -d 8.8.8.8 -p tcp --dport 443 -j DROP  # example: block Google DoH"),
            PlaybookStep(4, "Enable deep-packet inspection on the affected segment for 24 hours.",
                         "The attacker may switch to a new exfil destination — DPI catches the next attempt.",
                         "# Configure Suricata/Zeek on the segment switch with ET/Pro rules enabled"),
            PlaybookStep(5, "Quantify the data volume already exfiltrated from flow logs.",
                         "The volume determines breach notification obligations under GDPR/HIPAA.",
                         "zeek-cut id.orig_h id.resp_h resp_bytes < conn.log | awk '{sum+=$3} END{print sum/1024/1024\" MB\"}'"),
        ],
    ),

    # ── 16. Patch / remediate vulnerable service ──────────────────────────────
    ResponseAction(
        name="Patch or mitigate exploited vulnerability",
        description="Apply the vendor patch or a compensating control for the vulnerability being exploited.",
        tactics=["Initial Access", "Execution", "Privilege Escalation"],
        attack_profiles=["web_attack", "privilege_escalation", "supply_chain"],
        d3fend_technique="D3-SCP: Software Patching",
        risk_reduction=0.90,
        collateral_impact=0.5,
        reversibility=0.7,
        playbook=[
            PlaybookStep(1, "Identify the CVE or vulnerability class from the alert's rule description.",
                         "Wazuh rules in the 23000+ range map to specific CVEs — check the rule wiki."),
            PlaybookStep(2, "Check vendor advisory for an available patch.",
                         "Never apply a community patch to production — only vendor-signed packages.",
                         "# Check: apt-cache policy {package} or yum info {package}"),
            PlaybookStep(3, "Apply the patch in a staging environment first.",
                         "A botched patch on production during an active incident creates two simultaneous crises."),
            PlaybookStep(4, "If no patch exists, apply a WAF rule or network-level compensating control.",
                         "A virtual patch buys time without touching the application code.",
                         "# Example ModSecurity rule: SecRule ARGS '@contains {payload}' 'deny,status:403'"),
            PlaybookStep(5, "Re-scan after patching to confirm the vulnerability is no longer exploitable.",
                         "Incomplete patches are common — verify with the same technique the attacker used.",
                         "nuclei -u https://{target} -t cves/  # or relevant nuclei template"),
        ],
    ),

    # ── 17. Privilege containment ─────────────────────────────────────────────
    ResponseAction(
        name="Revoke elevated privileges",
        description="Remove sudo, wheel, or admin group membership for accounts involved in privilege escalation.",
        tactics=["Privilege Escalation", "Persistence", "Defense Evasion"],
        attack_profiles=["privilege_escalation", "insider_threat", "credential_theft"],
        d3fend_technique="D3-UBA: User Behavior Analysis",
        risk_reduction=0.78,
        collateral_impact=0.4,
        reversibility=0.95,
        playbook=[
            PlaybookStep(1, "Audit which accounts have sudo or admin rights on the affected host.",
                         "Privilege creep is common — this step often reveals more accounts than expected.",
                         "grep -E '^sudo|^wheel|^admin' /etc/group"),
            PlaybookStep(2, "Remove the compromised account from privileged groups.",
                         "Group membership removal takes effect at next login — kill existing sessions first.",
                         "gpasswd -d {username} sudo && gpasswd -d {username} wheel"),
            PlaybookStep(3, "Audit the sudoers file for NOPASSWD entries and time-limited exceptions.",
                         "NOPASSWD entries completely bypass the password barrier for sudo commands.",
                         "grep -E 'NOPASSWD|!authenticate' /etc/sudoers /etc/sudoers.d/*"),
            PlaybookStep(4, "Enable PAM-based sudo logging to capture all future escalation attempts.",
                         "Without logging, you won't know what the attacker did with elevated access.",
                         "# /etc/sudoers: Defaults log_output, iolog_dir=/var/log/sudo-io"),
            PlaybookStep(5, "Review files owned by the account for SUID/SGID binaries planted during the window.",
                         "An attacker with temporary root can plant a SUID binary that persists after demotion.",
                         "find / -user {username} -perm /4000 -o -user {username} -perm /2000 2>/dev/null"),
        ],
    ),

    # ── 18. Threat intel enrichment + IOC sweep ───────────────────────────────
    ResponseAction(
        name="IOC sweep and threat intel enrichment",
        description="Cross-reference all observed IPs, hashes, and domains against threat intel feeds and sweep the estate.",
        tactics=["Reconnaissance", "Initial Access", "Command and Control", "Exfiltration"],
        attack_profiles=["general", "c2_beaconing", "exfiltration", "supply_chain"],
        d3fend_technique="D3-TI: Threat Intelligence Feed Analysis",
        risk_reduction=0.40,
        collateral_impact=0.0,
        reversibility=1.0,
        playbook=[
            PlaybookStep(1, "Extract all IOCs from the finding: IPs, domains, file hashes, user agents.",
                         "A single finding may be the tip of a broader campaign — collect every observable."),
            PlaybookStep(2, "Query VirusTotal, AbuseIPDB, and Shodan for each IP/domain.",
                         "Multiple intel sources are needed — a clean VT result does not mean the IP is safe.",
                         "curl 'https://api.abuseipdb.com/api/v2/check?ipAddress={src_ip}' -H 'Key: {abuseipdb_key}'"),
            PlaybookStep(3, "Search your SIEM for any other host that has communicated with the same IOCs.",
                         "The host you detected is rarely the only compromised one.",
                         "# Wazuh query: data.src_ip:{src_ip} OR data.dns.question.name:{c2_domain}"),
            PlaybookStep(4, "Push the IOCs to your EDR platform for an estate-wide sweep.",
                         "EDR can scan endpoints that don't generate Wazuh events (e.g. off-network laptops)."),
            PlaybookStep(5, "Add confirmed malicious IOCs to your SOAR/SIEM watchlist for ongoing detection.",
                         "A one-time lookup is reactive — a watchlist entry turns it into persistent detection."),
        ],
    ),
]


# ─────────────────────────────────────────────────────────────────────────────
# D3FEND tactic map (fallback for findings with no matched action)
# ─────────────────────────────────────────────────────────────────────────────
D3FEND_TACTIC_MAP: dict[str, str] = {
    "Initial Access":        "D3-NTF: Network Traffic Filtering",
    "Execution":             "D3-PT: Process Termination",
    "Persistence":           "D3-EI: Executable Isolation",
    "Privilege Escalation":  "D3-UBA: User Behavior Analysis",
    "Defense Evasion":       "D3-EI: Executable Isolation",
    "Credential Access":     "D3-CH: Credential Hardening",
    "Discovery":             "D3-NTA: Network Traffic Analysis",
    "Lateral Movement":      "D3-NI: Network Isolation",
    "Collection":            "D3-NTA: Network Traffic Analysis",
    "Exfiltration":          "D3-NI: Network Isolation",
    "Reconnaissance":        "D3-NTF: Network Traffic Filtering",
    "Command and Control":   "D3-DNS: DNS Denylisting",
}


# ─────────────────────────────────────────────────────────────────────────────
# Attack profile inference
# Maps the finding's observable data to one or more profile tags so the scorer
# can weight actions that are actually relevant.
# ─────────────────────────────────────────────────────────────────────────────
def _infer_attack_profile(finding: Finding) -> set[str]:
    """
    Returns a set of attack profile strings inferred from the finding's
    MITRE tactic, severity, and SHAP feature values.
    shap_features is a list of dicts with keys: feature, value, direction.
    """
    profiles: set[str] = set()
    tactic = (finding.mitre_tactic or "").strip()
    severity = (finding.severity or "").lower()

    # Build a quick feature lookup from shap data  {feature_name: observed_value}
    feat: dict[str, float] = {}
    for f in (finding.shap_features or []):
        try:
            feat[f["feature"]] = float(f.get("value", 0))
        except (TypeError, ValueError):
            pass

    # ── Brute force ───────────────────────────────────────────────────────────
    if feat.get("failed_login_count", 0) >= 5:
        profiles.add("brute_force")

    # ── Credential theft (successful auth after failures, or priv-esc) ────────
    if feat.get("failed_login_count", 0) >= 3 and feat.get("successful_login_count", 0) >= 1:
        profiles.add("credential_theft")
    if feat.get("privilege_esc_count", 0) >= 1:
        profiles.add("credential_theft")

    # ── Privilege escalation ──────────────────────────────────────────────────
    if feat.get("privilege_esc_count", 0) >= 1 or tactic == "Privilege Escalation":
        profiles.add("privilege_escalation")

    # ── Port scan ─────────────────────────────────────────────────────────────
    if feat.get("port_scan_count", 0) >= 2 or tactic == "Reconnaissance":
        profiles.add("port_scan")

    # ── Lateral movement ──────────────────────────────────────────────────────
    if (feat.get("lateral_movement_count", 0) >= 1
            or feat.get("unique_agents", 0) >= 3
            or tactic == "Lateral Movement"):
        profiles.add("lateral_movement")

    # ── Persistence ───────────────────────────────────────────────────────────
    if (feat.get("new_file_count", 0) >= 2
            or feat.get("config_change_count", 0) >= 1
            or feat.get("process_spawn_count", 0) >= 3
            or tactic == "Persistence"):
        profiles.add("persistence")

    # ── C2 beaconing ──────────────────────────────────────────────────────────
    if (feat.get("outbound_connection_count", 0) >= 5
            or feat.get("dns_query_count", 0) >= 10
            or tactic == "Command and Control"):
        profiles.add("c2_beaconing")

    # ── DNS tunnelling (high DNS, low direct connections) ─────────────────────
    dns = feat.get("dns_query_count", 0)
    out = feat.get("outbound_connection_count", 0) or 1
    if dns >= 15 and dns / out > 5:
        profiles.add("dns_tunnelling")

    # ── Exfiltration ──────────────────────────────────────────────────────────
    if feat.get("exfil_volume_mb", 0) >= 10 or tactic == "Exfiltration":
        profiles.add("exfiltration")

    # ── Ransomware (file creation + deletion + config changes together) ───────
    if (feat.get("new_file_count", 0) >= 3
            and feat.get("deleted_file_count", 0) >= 3
            and feat.get("config_change_count", 0) >= 1):
        profiles.add("ransomware")

    # ── Insider threat (authenticated access, single IP, low noise) ──────────
    if (feat.get("successful_login_count", 0) >= 1
            and feat.get("failed_login_count", 0) <= 1
            and feat.get("same_ip_repeated", 0) == 1
            and feat.get("unique_src_ips", 0) == 1):
        profiles.add("insider_threat")

    # ── Web attack ────────────────────────────────────────────────────────────
    if tactic in ("Initial Access", "Execution") and feat.get("port_scan_count", 0) >= 1:
        profiles.add("web_attack")

    # ── Supply chain (process spawns with no login activity) ─────────────────
    if (feat.get("process_spawn_count", 0) >= 3
            and feat.get("failed_login_count", 0) == 0
            and feat.get("successful_login_count", 0) == 0):
        profiles.add("supply_chain")

    # Always include general as a safety net
    profiles.add("general")
    return profiles


# ─────────────────────────────────────────────────────────────────────────────
# Scoring
# ─────────────────────────────────────────────────────────────────────────────
def _compute_score(
    action: ResponseAction,
    severity_weight: float,
    profile_match: bool,
) -> float:
    """
    Weighted score:
      risk_reduction   — higher is better; emphasis increases with severity
      collateral_impact — lower is better
      reversibility    — higher is better; small bonus
      profile_match    — full score if the action matches an inferred profile;
                         halved otherwise (still surfaced, just ranked lower)
    """
    rr = action.risk_reduction * (0.50 + 0.30 * severity_weight)
    ci = (1.0 - action.collateral_impact) * max(0.05, 0.30 - 0.10 * severity_weight)
    rv = action.reversibility * 0.20
    raw = rr + ci + rv
    return round(raw * (1.0 if profile_match else 0.45), 4)


# ─────────────────────────────────────────────────────────────────────────────
# Public API
# ─────────────────────────────────────────────────────────────────────────────
def score_actions(finding: Finding) -> list[dict]:
    """
    Main entry point. Returns a ranked list (top 5) of response action dicts.

    Each dict contains:
      name, description, d3fend_technique, score,
      risk_reduction, collateral_impact, reversibility,
      playbook  (list of {step, instruction, why, command})
    """
    severity_weight = {"critical": 1.0, "high": 0.7, "medium": 0.4}.get(
        (finding.severity or "medium").lower(), 0.4
    )
    profiles = _infer_attack_profile(finding)

    results = []
    for action in ACTION_CATALOG:
        profile_match = bool(set(action.attack_profiles) & profiles)
        score = _compute_score(action, severity_weight, profile_match)
        results.append({
            "name":              action.name,
            "description":       action.description,
            "d3fend_technique":  action.d3fend_technique,
            "score":             score,
            "risk_reduction":    action.risk_reduction,
            "collateral_impact": action.collateral_impact,
            "reversibility":     action.reversibility,
            "matched_profiles":  sorted(set(action.attack_profiles) & profiles),
            "playbook": [
                {
                    "step":        s.step,
                    "instruction": s.instruction,
                    "why":         s.why,
                    "command":     _inject_context_str(s.command, finding),
                }
                for s in action.playbook
            ],
        })

    results.sort(key=lambda x: x["score"], reverse=True)
    return results[:5]


def _inject_context_str(cmd: Optional[str], finding: Finding) -> Optional[str]:
    """Replace {placeholder} tokens in a command string with real values."""
    if not cmd:
        return None
    src_ip = (finding.matched_alerts[0].src_ip
              if finding.matched_alerts else "UNKNOWN_IP") or "UNKNOWN_IP"
    agent  = (finding.matched_alerts[0].agent_name
              if finding.matched_alerts else "UNKNOWN_HOST") or "UNKNOWN_HOST"
    return (cmd
            .replace("{src_ip}",       src_ip)
            .replace("{agent_name}",   agent)
            .replace("{agent_iface}",  "eth0")
            .replace("{username}",     "TARGET_USER")
            .replace("{pid}",          "TARGET_PID")
            .replace("{filepath}",     "TARGET_FILE")
            .replace("{service}",      "TARGET_SERVICE")
            .replace("{service_account}", "TARGET_SVC_ACCT")
            .replace("{port}",         "TARGET_PORT")
            .replace("{exfil_dst}",    "EXFIL_DST")
            .replace("{c2_domain}",    "C2_DOMAIN")
            .replace("{c2_ip}",        "C2_IP")
            .replace("{sinkhole_ip}",  "SINKHOLE_IP")
            .replace("{agent_ip}",     src_ip)
            .replace("{target}",       agent))


def get_d3fend_for_tactic(tactic: str) -> str:
    """Quick lookup used by the Finding model and email notifier."""
    return D3FEND_TACTIC_MAP.get(tactic, "D3-NTA: Network Traffic Analysis")