"""
Industry-Scale Alert Data Generator

Generates 10,000-50,000 alerts per day (industry standard SOC volume)
with separate CSV files for each alert type.

Alert Types (8 categories):
1. Malware Detection (EDR)
2. Brute Force (SIEM)
3. Port Scan (NDR)
4. Privilege Escalation (EDR)
5. Data Exfiltration (DLP)
6. Anomalous Behavior (UEBA)
7. Failed Logins (SIEM)
8. Lateral Movement (NDR)

Industry Reference:
- Average enterprise SOC: 10,000-50,000 alerts per day (Gartner, 2025)
- False positive rate: 85-95%
- Alert-to-action ratio: ~1%
"""

import csv
import json
import random
import os
import sys
import time
from datetime import datetime, timedelta
from pathlib import Path
from collections import defaultdict

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))


# ─── Industry-Standard Alert Distribution ────────────────────────────────────
# Based on real SOC telemetry from Gartner, Ponemon Institute, SANS reports
ALERT_DISTRIBUTION = {
    "malware_detection": {
        "daily_percentage": 0.08,   # 8% of total alerts
        "source": "EDR",
        "false_positive_rate": 0.60,
        "mitre_techniques": ["T1204", "T1059", "T1486", "T1547", "T1055"],
        "severity_weights": {
            "low": 0.15, "medium": 0.45, "high": 0.30, "critical": 0.10
        },
        "templates": [
            ("Ransomware Detected", "Ransomware variant detected on {hostname}: file encryption activity in {path}", 10, 6.0, 0.92),
            ("Emotet Banking Trojan", "Emotet trojan detected via macro execution on {hostname}", 9, 5.0, 0.88),
            ("Cryptominer Detected", "Cryptocurrency mining process detected on {hostname} (CPU usage spike to {cpu}%)", 7, 3.0, 0.85),
            ("Suspicious PowerShell", "Obfuscated PowerShell execution detected on {hostname}: {ps_cmd}", 8, 4.0, 0.78),
            ("Trojan Dropper", "Trojan dropper identified in {path} on {hostname}", 8, 4.5, 0.82),
            ("Fileless Malware", "Memory-only malware execution detected on {hostname} via {technique}", 9, 5.5, 0.75),
            ("Adware/PUP Detected", "Potentially unwanted program detected on {hostname}: {pup_name}", 3, 1.0, 0.90),
            ("Worm Activity", "Self-replicating worm behavior detected on {hostname}, spreading via {vector}", 9, 5.0, 0.87),
            ("Rootkit Detection", "Rootkit activity detected on {hostname}: hidden processes and modified kernel modules", 10, 7.0, 0.80),
            ("Spyware Found", "Spyware application {spyware_name} detected collecting data on {hostname}", 7, 3.5, 0.83),
        ]
    },
    "brute_force": {
        "daily_percentage": 0.22,   # 22% — most common alert type
        "source": "SIEM",
        "false_positive_rate": 0.85,
        "mitre_techniques": ["T1110", "T1078", "T1133"],
        "severity_weights": {
            "low": 0.40, "medium": 0.40, "high": 0.15, "critical": 0.05
        },
        "templates": [
            ("SSH Brute Force", "Multiple failed SSH login attempts from {src_ip} to {hostname}:{port} ({count} attempts in {window}min)", 7, 1.0, 0.85),
            ("RDP Brute Force", "Brute force attack on RDP service of {hostname} from {src_ip} ({count} failed attempts)", 8, 1.5, 0.88),
            ("Database Auth Failure", "Multiple failed database authentication attempts on {hostname} ({db_type}) from {src_ip}", 7, 1.0, 0.82),
            ("Web Admin Brute Force", "Brute force on admin panel {url} from {src_ip} ({count} attempts)", 6, 0.5, 0.75),
            ("FTP Brute Force", "Repeated FTP login failures on {hostname} from {src_ip}", 5, 0.5, 0.80),
            ("SMTP Auth Brute Force", "SMTP authentication brute force from {src_ip} targeting {hostname}", 6, 0.5, 0.78),
            ("API Key Brute Force", "API endpoint {endpoint} receiving brute force requests from {src_ip}", 7, 1.0, 0.72),
            ("VPN Login Attacks", "Multiple failed VPN login attempts for user {username} from {src_ip}", 6, 1.0, 0.85),
            ("Kerberos Brute Force", "Kerberos AS-REQ brute force detected from {src_ip} against domain {domain}", 8, 1.5, 0.88),
            ("Password Spray", "Password spray attack detected: {count} users targeted from {src_ip} with common passwords", 8, 2.0, 0.82),
        ]
    },
    "port_scan": {
        "daily_percentage": 0.15,   # 15%
        "source": "NDR",
        "false_positive_rate": 0.70,
        "mitre_techniques": ["T1595", "T1046", "T1018"],
        "severity_weights": {
            "low": 0.50, "medium": 0.35, "high": 0.12, "critical": 0.03
        },
        "templates": [
            ("Full TCP Port Scan", "Full TCP port scan from {src_ip} targeting {hostname} ({ports_scanned} ports in {window}s)", 5, 0.5, 0.92),
            ("SYN Stealth Scan", "SYN stealth scan from {src_ip} targeting subnet {subnet}", 6, 1.0, 0.88),
            ("Service Enumeration", "Service version enumeration on {hostname} from {src_ip} (nmap-style fingerprinting)", 4, 0.5, 0.90),
            ("UDP Scan Detected", "UDP port scan from {src_ip} targeting {hostname} (DNS/SNMP/NTP ports)", 4, 0.5, 0.85),
            ("XMAS Scan", "TCP XMAS scan detected from {src_ip} targeting {hostname}", 5, 0.5, 0.87),
            ("ACK Scan", "TCP ACK scan detected from {src_ip} (firewall rule probing)", 3, 0.5, 0.82),
            ("OS Fingerprinting", "OS fingerprinting attempt from {src_ip} against {hostname}", 4, 0.5, 0.88),
            ("Horizontal Scan", "Horizontal scan from {src_ip} on port {port} across {num_hosts} hosts", 6, 1.0, 0.90),
            ("Vulnerability Scan", "Automated vulnerability scanner detected from {src_ip} targeting {hostname}", 5, 1.0, 0.85),
            ("Internal Recon", "Internal network reconnaissance from {hostname} scanning {num_hosts} internal hosts", 7, 1.5, 0.80),
        ]
    },
    "privilege_escalation": {
        "daily_percentage": 0.05,   # 5% — rare but critical
        "source": "EDR",
        "false_positive_rate": 0.55,
        "mitre_techniques": ["T1068", "T1548", "T1134", "T1547", "T1078"],
        "severity_weights": {
            "low": 0.05, "medium": 0.25, "high": 0.45, "critical": 0.25
        },
        "templates": [
            ("Sudo Exploitation", "Privilege escalation via sudo vulnerability (CVE-{cve}) on {hostname} by {username}", 9, 4.0, 0.85),
            ("Token Manipulation", "Access token manipulation detected on {hostname}: {username} impersonating {target_user}", 9, 3.0, 0.80),
            ("Kernel Exploit", "Kernel privilege escalation attempt on {hostname} via {exploit_name}", 10, 5.0, 0.78),
            ("UAC Bypass", "User Account Control bypass detected on {hostname} using {technique}", 8, 2.0, 0.82),
            ("SUID Abuse", "SUID binary abuse on {hostname}: {binary} executed by {username}", 8, 3.0, 0.85),
            ("DLL Hijacking", "DLL hijacking attempt on {hostname}: malicious DLL loaded by {process}", 8, 3.5, 0.77),
            ("Named Pipe Impersonation", "Named pipe impersonation on {hostname} by {username} targeting SYSTEM", 9, 4.0, 0.80),
            ("Setuid Modification", "Unauthorized setuid flag set on {binary} on {hostname}", 9, 3.5, 0.88),
            ("Group Policy Abuse", "Group Policy modification for privilege escalation by {username} in domain {domain}", 9, 4.5, 0.82),
            ("Service Binary Replacement", "Windows service binary replaced on {hostname}: {service_name}", 10, 5.0, 0.85),
        ]
    },
    "data_exfiltration": {
        "daily_percentage": 0.03,   # 3% — rare, high impact
        "source": "DLP",
        "false_positive_rate": 0.50,
        "mitre_techniques": ["T1041", "T1048", "T1567", "T1537", "T1020"],
        "severity_weights": {
            "low": 0.05, "medium": 0.20, "high": 0.45, "critical": 0.30
        },
        "templates": [
            ("Large File Transfer", "Suspicious large file transfer ({size}MB) from {hostname} to external IP {dst_ip}", 8, 5.0, 0.75),
            ("S3 Bucket Exfiltration", "Unusual AWS S3 bucket ({bucket}) access pattern from {hostname}: {num_files} files downloaded", 9, 6.0, 0.82),
            ("DNS Tunneling", "DNS tunneling detected from {hostname}: abnormal query volume to {domain} ({queries} queries/min)", 9, 7.0, 0.88),
            ("Email Data Leak", "Sensitive data ({data_type}) sent via email from {username}@{hostname} to {recipient}", 7, 3.0, 0.70),
            ("Cloud Storage Upload", "Bulk upload to {cloud_provider} from {hostname}: {size}GB of data transferred", 8, 5.0, 0.78),
            ("USB Mass Storage", "Large data copy to USB device on {hostname} by {username}: {size}GB", 7, 3.0, 0.90),
            ("ICMP Tunneling", "ICMP data exfiltration tunnel from {hostname} to {dst_ip}", 9, 7.0, 0.85),
            ("FTP Exfiltration", "Bulk FTP upload from {hostname} to {dst_ip}: {num_files} files ({size}MB)", 8, 4.0, 0.82),
            ("Encrypted Channel Exfil", "High-volume encrypted traffic from {hostname} to unknown external host {dst_ip}", 8, 5.0, 0.68),
            ("Database Dump Detected", "Database dump operation detected on {hostname}: {db_name} exported by {username}", 10, 8.0, 0.85),
        ]
    },
    "anomalous_behavior": {
        "daily_percentage": 0.12,   # 12%
        "source": "UEBA",
        "false_positive_rate": 0.80,
        "mitre_techniques": ["T1078", "T1087", "T1482", "T1069", "T1033"],
        "severity_weights": {
            "low": 0.30, "medium": 0.45, "high": 0.20, "critical": 0.05
        },
        "templates": [
            ("After-Hours Access", "Unusual after-hours login from {username} on {hostname} at {time} (normal hours: {normal_hours})", 5, 1.0, 0.65),
            ("Geo-Impossible Travel", "User {username} logged in from {city1} and {city2} within {minutes}min (distance: {km}km)", 8, 2.0, 0.85),
            ("Unusual Data Access", "User {username} accessed {num_files} files outside normal pattern in {directory}", 6, 2.0, 0.70),
            ("Abnormal Process Execution", "User {username} executed unusual process {process} on {hostname}", 7, 2.5, 0.75),
            ("Access Pattern Anomaly", "User {username} access pattern deviation: {deviation}% from baseline", 5, 1.5, 0.60),
            ("Unusual Network Connections", "Host {hostname} connecting to {num_hosts} unusual external IPs", 6, 2.0, 0.72),
            ("Off-Site VPN Anomaly", "VPN session from {username} at unusual location: {location}", 5, 1.0, 0.68),
            ("Privilege Usage Anomaly", "User {username} using elevated privileges unusually: {num_actions} admin actions", 7, 2.0, 0.75),
            ("Data Hoarding", "User {username} downloading {num_files} files from {share} (10x normal volume)", 7, 2.5, 0.72),
            ("Dormant Account Activity", "Dormant account {username} (inactive {days} days) suddenly active on {hostname}", 8, 2.0, 0.88),
        ]
    },
    "failed_logins": {
        "daily_percentage": 0.25,   # 25% — highest volume
        "source": "SIEM",
        "false_positive_rate": 0.92,
        "mitre_techniques": ["T1110", "T1078", "T1556"],
        "severity_weights": {
            "low": 0.55, "medium": 0.35, "high": 0.08, "critical": 0.02
        },
        "templates": [
            ("Multiple Failed Logins", "Multiple failed login attempts for {username} on {hostname}: {count} failures in {window}min", 5, 0.5, 0.90),
            ("Failed Admin Access", "Failed administrator login attempts on {hostname} from {src_ip} ({count} failures)", 6, 1.0, 0.88),
            ("Locked Account", "Account {username} locked after {count} consecutive failed login attempts", 4, 0.5, 0.92),
            ("Service Account Failure", "Service account {username} authentication failure on {hostname} ({service})", 5, 1.0, 0.85),
            ("Cross-Domain Login Failure", "Failed cross-domain authentication from {src_domain} to {dst_domain} for {username}", 5, 1.0, 0.80),
            ("MFA Failure", "Multi-factor authentication failure for {username}: {mfa_method} challenge failed", 6, 1.0, 0.88),
            ("Expired Credential", "Login attempt with expired credentials for {username} on {hostname}", 3, 0.5, 0.95),
            ("Disabled Account Login", "Login attempt on disabled account {username} from {src_ip}", 6, 1.0, 0.92),
            ("Certificate Auth Failure", "Certificate-based authentication failure on {hostname}: invalid/expired cert", 5, 1.0, 0.85),
            ("SSO Token Failure", "Single sign-on token validation failure for {username} on {hostname}", 4, 0.5, 0.88),
        ]
    },
    "lateral_movement": {
        "daily_percentage": 0.10,   # 10%
        "source": "NDR",
        "false_positive_rate": 0.65,
        "mitre_techniques": ["T1021", "T1570", "T1563", "T1550", "T1072"],
        "severity_weights": {
            "low": 0.10, "medium": 0.30, "high": 0.40, "critical": 0.20
        },
        "templates": [
            ("SMB Lateral Movement", "SMB lateral movement from {src_host} to {hostname}: accessing \\\\{hostname}\\{share}", 8, 3.0, 0.85),
            ("WMI Remote Execution", "Remote WMI execution on {hostname} initiated by {src_host}: {command}", 8, 4.0, 0.82),
            ("PSExec Usage", "PSExec remote execution from {src_host} to {hostname}: running {process}", 9, 5.0, 0.88),
            ("RDP Lateral Movement", "Suspicious RDP connection from {src_host} to {hostname} by {username}", 7, 2.0, 0.80),
            ("Pass-the-Hash", "Pass-the-hash attack detected: {src_host} using NTLM hash to access {hostname}", 10, 5.0, 0.85),
            ("Pass-the-Ticket", "Kerberos ticket reuse detected from {src_host} to {hostname}", 10, 5.0, 0.82),
            ("SSH Pivoting", "SSH tunnel/pivot detected from {src_host} through {hostname} to {dst_host}", 8, 4.0, 0.80),
            ("WinRM Lateral", "WinRM remote session from {src_host} to {hostname} by {username}", 8, 3.0, 0.85),
            ("DCOM Exploitation", "DCOM lateral movement from {src_host} to {hostname} via {dcom_app}", 9, 4.5, 0.78),
            ("Admin Share Access", "Unauthorized admin share access \\\\{hostname}\\C$ from {src_host}", 8, 3.0, 0.88),
        ]
    }
}

# ─── Infrastructure Data ─────────────────────────────────────────────────────

HOSTNAMES = {
    "critical": [
        "DB-PROD-01", "DB-PROD-02", "DB-PROD-03",
        "PAYMENT-SRV-01", "PAYMENT-SRV-02",
        "DC-PRIMARY", "DC-SECONDARY",
        "EXCHANGE-SRV-01", "EXCHANGE-SRV-02",
        "SAP-PROD-01", "SAP-PROD-02",
        "CORE-BANKING-01", "TRADE-ENGINE-01",
    ],
    "high": [
        "WEB-SERVER-01", "WEB-SERVER-02", "WEB-SERVER-03", "WEB-SERVER-04",
        "APP-SERVER-01", "APP-SERVER-02", "APP-SERVER-03",
        "AD-SERVER-01", "AD-SERVER-02",
        "DNS-SERVER-01", "DNS-SERVER-02",
        "PROXY-SRV-01", "PROXY-SRV-02",
        "MAIL-RELAY-01", "VPN-GW-01",
        "CI-CD-SERVER-01", "JENKINS-01",
        "KUBERNETES-MASTER-01",
    ],
    "medium": [
        f"WORKSTATION-{i:03d}" for i in range(1, 51)
    ] + [
        "DEV-SERVER-01", "DEV-SERVER-02", "DEV-SERVER-03",
        "STAGING-SRV-01", "STAGING-SRV-02",
        "FILE-SERVER-01", "FILE-SERVER-02",
        "PRINT-SRV-01",
        "MONITORING-SRV-01",
        "BACKUP-SRV-01",
    ],
    "low": [
        "TEST-ENV-01", "TEST-ENV-02", "TEST-ENV-03",
        "SANDBOX-01", "SANDBOX-02",
        "DEV-VM-01", "DEV-VM-02", "DEV-VM-03",
        "LAB-PC-01", "LAB-PC-02",
        "GUEST-WIFI-AP-01",
        "IOT-SENSOR-01", "IOT-SENSOR-02",
    ]
}

USERNAMES = [f"user{i:04d}" for i in range(1, 501)] + [
    "admin", "svc_backup", "svc_monitoring", "svc_deploy",
    "svc_database", "svc_webapp", "root", "administrator",
    "john.doe", "jane.smith", "bob.johnson", "alice.williams",
    "charlie.brown", "david.wilson", "emily.taylor",
]

EXTERNAL_IPS = [f"{random.randint(1,223)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}" for _ in range(500)]

INTERNAL_SUBNETS = ["10.0.1", "10.0.2", "10.0.3", "10.1.1", "10.1.2",
                    "172.16.1", "172.16.2", "192.168.1", "192.168.10"]

# ─── Value generators ────────────────────────────────────────────────────────

def _rand_ip(internal=True):
    if internal:
        subnet = random.choice(INTERNAL_SUBNETS)
        return f"{subnet}.{random.randint(1,254)}"
    return random.choice(EXTERNAL_IPS)

def _rand_host(criticality=None):
    if criticality is None:
        r = random.random()
        if r < 0.10: criticality = "critical"
        elif r < 0.35: criticality = "high"
        elif r < 0.75: criticality = "medium"
        else: criticality = "low"
    return random.choice(HOSTNAMES[criticality]), criticality

def _rand_severity(weights):
    r = random.random()
    cumulative = 0
    for level, w in weights.items():
        cumulative += w
        if r < cumulative:
            if level == "low": return random.randint(1, 3)
            elif level == "medium": return random.randint(4, 6)
            elif level == "high": return random.randint(7, 8)
            else: return random.randint(9, 10)
    return random.randint(4, 6)

CRITICALITY_MULTIPLIER = {"critical": 3.0, "high": 2.0, "medium": 1.5, "low": 1.0}

def _fill_template(template_desc):
    """Fill in placeholder tokens with realistic random values."""
    replacements = {
        "{src_ip}": _rand_ip(False),
        "{dst_ip}": _rand_ip(False),
        "{hostname}": _rand_host()[0],
        "{src_host}": _rand_host()[0],
        "{dst_host}": _rand_host()[0],
        "{username}": random.choice(USERNAMES),
        "{target_user}": random.choice(["SYSTEM", "Administrator", "root", "NT AUTHORITY\\SYSTEM"]),
        "{port}": str(random.choice([22, 80, 443, 445, 3389, 3306, 5432, 8080, 8443])),
        "{count}": str(random.randint(5, 500)),
        "{window}": str(random.randint(1, 60)),
        "{path}": random.choice(["C:\\Users\\Public\\Downloads\\", "/tmp/", "/var/log/", "C:\\Windows\\Temp\\"]),
        "{url}": random.choice(["/admin", "/wp-admin", "/login", "/api/auth"]),
        "{cpu}": str(random.randint(85, 100)),
        "{ps_cmd}": random.choice(["IEX(New-Object Net.Webclient).downloadstring()", "Invoke-Mimikatz", "Invoke-Expression", "Set-ExecutionPolicy Bypass"]),
        "{technique}": random.choice(["process hollowing", "reflective injection", "AMSI bypass", "AppDomain injection"]),
        "{pup_name}": random.choice(["SearchProtect", "BrowserModifier", "Conduit.Toolbar", "ASK.Toolbar"]),
        "{spyware_name}": random.choice(["FinSpy", "Pegasus", "DarkComet", "NjRAT"]),
        "{vector}": random.choice(["SMB", "email attachment", "USB", "network share"]),
        "{db_type}": random.choice(["MySQL", "PostgreSQL", "MSSQL", "Oracle", "MongoDB"]),
        "{endpoint}": random.choice(["/api/v1/login", "/api/auth/token", "/oauth/token"]),
        "{domain}": random.choice(["corp.local", "enterprise.int", "acme.local", "prod.internal"]),
        "{subnet}": random.choice(INTERNAL_SUBNETS) + ".0/24",
        "{ports_scanned}": str(random.randint(100, 65535)),
        "{num_hosts}": str(random.randint(5, 250)),
        "{cve}": f"2025-{random.randint(10000, 99999)}",
        "{exploit_name}": random.choice(["DirtyPipe", "PwnKit", "Baron Samedit", "PrintNightmare"]),
        "{binary}": random.choice(["/usr/bin/find", "/usr/bin/vim", "/usr/bin/python3", "svchost.exe"]),
        "{process}": random.choice(["explorer.exe", "svchost.exe", "cmd.exe", "powershell.exe"]),
        "{service_name}": random.choice(["WindowsUpdate", "Spooler", "WinDefend", "MSSQLSERVER"]),
        "{size}": str(random.randint(50, 5000)),
        "{bucket}": f"s3://company-{random.choice(['backup', 'data', 'reports', 'logs'])}-{random.randint(1,99)}",
        "{num_files}": str(random.randint(10, 10000)),
        "{queries}": str(random.randint(100, 5000)),
        "{data_type}": random.choice(["PII", "credit card numbers", "patient records", "source code", "trade secrets"]),
        "{recipient}": f"ext{random.randint(1,100)}@gmail.com",
        "{cloud_provider}": random.choice(["Google Drive", "Dropbox", "OneDrive", "iCloud"]),
        "{db_name}": random.choice(["customers_db", "orders_db", "hr_records", "financial_data"]),
        "{time}": f"{random.randint(0,5):02d}:{random.randint(0,59):02d} AM",
        "{normal_hours}": "9:00 AM - 6:00 PM",
        "{city1}": random.choice(["New York", "London", "Mumbai", "Tokyo", "Sydney"]),
        "{city2}": random.choice(["Moscow", "Beijing", "São Paulo", "Lagos", "Dubai"]),
        "{minutes}": str(random.randint(5, 30)),
        "{km}": str(random.randint(3000, 15000)),
        "{directory}": random.choice(["/finance/reports", "C:\\HR\\Payroll", "/engineering/designs", "\\\\FileServer\\Confidential"]),
        "{deviation}": str(random.randint(150, 500)),
        "{location}": random.choice(["Unknown VPN endpoint", "Tor exit node", "Foreign IP range", "Hosting provider"]),
        "{num_actions}": str(random.randint(10, 100)),
        "{share}": random.choice(["ADMIN$", "C$", "IPC$", "SYSVOL", "shared_data"]),
        "{days}": str(random.randint(30, 365)),
        "{command}": random.choice(["cmd.exe /c whoami", "powershell -enc ...", "wmic process list", "net user /domain"]),
        "{dcom_app}": random.choice(["MMC20.Application", "ShellWindows", "ShellBrowserWindow"]),
        "{mfa_method}": random.choice(["TOTP", "SMS", "Push notification", "Hardware token"]),
        "{src_domain}": "external.domain",
        "{dst_domain}": "corp.local",
        "{service}": random.choice(["SQL Agent", "IIS AppPool", "Apache", "nginx"]),
    }
    result = template_desc
    for token, value in replacements.items():
        result = result.replace(token, value)
    return result


# ─── CSV field order ──────────────────────────────────────────────────────────

CSV_FIELDS = [
    "alert_id", "timestamp", "severity", "alert_type", "alert_name",
    "description", "hostname", "ip_address", "source_ip",
    "asset_criticality", "criticality_multiplier",
    "investigation_time_hours", "detection_confidence",
    "mitre_technique", "mitre_tactic", "alert_source",
    "risk_score", "is_critical_system", "requires_approval",
    "is_false_positive"
]

MITRE_TACTIC_MAP = {
    "T1204": "Execution", "T1059": "Execution", "T1486": "Impact",
    "T1547": "Persistence", "T1055": "Defense Evasion",
    "T1110": "Credential Access", "T1078": "Initial Access", "T1133": "Initial Access",
    "T1595": "Reconnaissance", "T1046": "Discovery", "T1018": "Discovery",
    "T1068": "Privilege Escalation", "T1548": "Privilege Escalation",
    "T1134": "Privilege Escalation",
    "T1041": "Exfiltration", "T1048": "Exfiltration", "T1567": "Exfiltration",
    "T1537": "Exfiltration", "T1020": "Exfiltration",
    "T1087": "Discovery", "T1482": "Discovery", "T1069": "Discovery", "T1033": "Discovery",
    "T1556": "Credential Access",
    "T1021": "Lateral Movement", "T1570": "Lateral Movement",
    "T1563": "Lateral Movement", "T1550": "Lateral Movement", "T1072": "Lateral Movement",
}


def generate_alerts_for_type(alert_type: str, config: dict,
                             total_daily: int, day_date: datetime,
                             start_id: int) -> list[dict]:
    """Generate all alerts for a given type for one day."""
    count = max(1, int(total_daily * config["daily_percentage"]))
    alerts = []

    for i in range(count):
        template = random.choice(config["templates"])
        tpl_name, tpl_desc, tpl_sev, tpl_time, tpl_conf = template

        hostname, criticality = _rand_host()
        severity = _rand_severity(config["severity_weights"])

        # Override severity for specific template severity (with jitter)
        if random.random() < 0.3:
            severity = max(1, min(10, tpl_sev + random.randint(-1, 1)))

        investigation_time = round(tpl_time * random.uniform(0.7, 1.4), 2)
        confidence = round(min(1.0, tpl_conf * random.uniform(0.85, 1.05)), 3)

        mitre_tech = random.choice(config["mitre_techniques"])

        # Determine false positive status
        is_fp = random.random() < config["false_positive_rate"]

        # Generate timestamp spread over 24 hours
        seconds_into_day = random.randint(0, 86399)
        timestamp = day_date + timedelta(seconds=seconds_into_day)

        risk_score = round(severity * CRITICALITY_MULTIPLIER[criticality] * confidence, 2)
        is_critical = criticality == "critical"
        requires_approval = is_critical or hostname.startswith(("PAYMENT", "DC-", "DB-PROD"))

        alert = {
            "alert_id": f"ALERT-{start_id + i:07d}",
            "timestamp": timestamp.isoformat(),
            "severity": severity,
            "alert_type": alert_type,
            "alert_name": tpl_name,
            "description": _fill_template(tpl_desc),
            "hostname": hostname,
            "ip_address": _rand_ip(True),
            "source_ip": _rand_ip(False) if random.random() > 0.3 else "",
            "asset_criticality": criticality,
            "criticality_multiplier": CRITICALITY_MULTIPLIER[criticality],
            "investigation_time_hours": investigation_time,
            "detection_confidence": confidence,
            "mitre_technique": mitre_tech,
            "mitre_tactic": MITRE_TACTIC_MAP.get(mitre_tech, "Unknown"),
            "alert_source": config["source"],
            "risk_score": risk_score,
            "is_critical_system": is_critical,
            "requires_approval": requires_approval,
            "is_false_positive": is_fp,
        }
        alerts.append(alert)

    # Sort by timestamp
    alerts.sort(key=lambda a: a["timestamp"])
    return alerts


def write_csv(alerts: list[dict], filepath: str):
    """Write alerts to a CSV file."""
    os.makedirs(os.path.dirname(filepath), exist_ok=True)
    with open(filepath, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_FIELDS)
        writer.writeheader()
        writer.writerows(alerts)


def main():
    print("=" * 80)
    print("  Q-GUARD  |  Industry-Scale Synthetic Alert Generator")
    print("  Simulating enterprise SOC with 10,000 – 50,000 alerts per day")
    print("=" * 80)

    random.seed(42)

    # ── Configuration ─────────────────────────────────────────────────────────
    TOTAL_DAILY_ALERTS = 25_000       # Middle of 10k-50k range
    NUM_DAYS           = 1            # Generate 1 day of data
    OUTPUT_DIR         = Path("generated_data/industry_scale")
    DAY_START          = datetime(2026, 2, 17, 0, 0, 0)

    print(f"\n  Configuration:")
    print(f"    Total alerts/day : {TOTAL_DAILY_ALERTS:,}")
    print(f"    Days             : {NUM_DAYS}")
    print(f"    Date             : {DAY_START.strftime('%Y-%m-%d')}")
    print(f"    Output directory : {OUTPUT_DIR}")

    # Show distribution
    print(f"\n  Expected Alert Distribution:")
    print(f"  {'Alert Type':<25} {'%':>5}  {'Count':>8}  {'FP Rate':>8}  {'Source':<6}")
    print(f"  {'-'*60}")
    for atype, cfg in ALERT_DISTRIBUTION.items():
        count = int(TOTAL_DAILY_ALERTS * cfg["daily_percentage"])
        print(f"  {atype:<25} {cfg['daily_percentage']*100:>4.0f}%  {count:>8,}  {cfg['false_positive_rate']*100:>6.0f}%  {cfg['source']:<6}")
    total_check = sum(v["daily_percentage"] for v in ALERT_DISTRIBUTION.values())
    print(f"  {'TOTAL':<25} {total_check*100:>4.0f}%  {TOTAL_DAILY_ALERTS:>8,}")

    start_time = time.time()
    global_id = 1
    all_alerts = []
    type_counts = {}

    for day in range(NUM_DAYS):
        day_date = DAY_START + timedelta(days=day)
        day_str = day_date.strftime("%Y-%m-%d")
        print(f"\n  Generating day {day+1}/{NUM_DAYS}: {day_str} ...")

        for alert_type, config in ALERT_DISTRIBUTION.items():
            alerts = generate_alerts_for_type(
                alert_type, config, TOTAL_DAILY_ALERTS, day_date, global_id
            )
            global_id += len(alerts)

            # Write per-type CSV
            filename = f"{OUTPUT_DIR}/{alert_type}.csv"
            write_csv(alerts, filename)
            type_counts[alert_type] = len(alerts)
            all_alerts.extend(alerts)

            print(f"    ✓ {alert_type:<25} → {len(alerts):>6,} alerts  → {filename}")

    # Write combined CSV
    all_alerts.sort(key=lambda a: a["timestamp"])
    combined_path = f"{OUTPUT_DIR}/all_alerts_combined.csv"
    write_csv(all_alerts, combined_path)

    elapsed = time.time() - start_time

    # ── Summary Statistics ────────────────────────────────────────────────────
    print(f"\n{'='*80}")
    print(f"  GENERATION COMPLETE")
    print(f"{'='*80}")
    print(f"  Total alerts generated : {len(all_alerts):,}")
    print(f"  Generation time        : {elapsed:.2f}s")
    print(f"  Alerts per second      : {len(all_alerts)/elapsed:,.0f}")
    print(f"  Combined CSV           : {combined_path}")
    print(f"\n  Per-Type Files:")
    for atype, count in type_counts.items():
        fp_count = sum(1 for a in all_alerts if a["alert_type"] == atype and a["is_false_positive"])
        tp_count = count - fp_count
        print(f"    {atype:<25} {count:>6,} alerts  "
              f"(TP: {tp_count:>5,}  FP: {fp_count:>5,}  "
              f"FP%: {fp_count/count*100:.0f}%)")

    # Severity breakdown
    sev_counts = defaultdict(int)
    for a in all_alerts:
        if a["severity"] <= 3: sev_counts["Low (1-3)"] += 1
        elif a["severity"] <= 6: sev_counts["Medium (4-6)"] += 1
        elif a["severity"] <= 8: sev_counts["High (7-8)"] += 1
        else: sev_counts["Critical (9-10)"] += 1

    print(f"\n  Severity Distribution:")
    for sev, cnt in sorted(sev_counts.items()):
        bar = "█" * int(cnt / len(all_alerts) * 50)
        print(f"    {sev:<18} {cnt:>6,}  ({cnt/len(all_alerts)*100:.1f}%)  {bar}")

    # Criticality breakdown
    crit_counts = defaultdict(int)
    for a in all_alerts:
        crit_counts[a["asset_criticality"]] += 1

    print(f"\n  Asset Criticality:")
    for crit in ["critical", "high", "medium", "low"]:
        cnt = crit_counts.get(crit, 0)
        print(f"    {crit:<12} {cnt:>6,}  ({cnt/len(all_alerts)*100:.1f}%)")

    # Risk score summary
    scores = [a["risk_score"] for a in all_alerts]
    print(f"\n  Risk Scores:")
    print(f"    Min   : {min(scores):.2f}")
    print(f"    Max   : {max(scores):.2f}")
    print(f"    Mean  : {sum(scores)/len(scores):.2f}")
    print(f"    Total : {sum(scores):,.2f}")

    # Investigation time
    times = [a["investigation_time_hours"] for a in all_alerts]
    print(f"\n  Investigation Time:")
    print(f"    Total required      : {sum(times):,.1f} hours")
    print(f"    SOC capacity (5 analysts × 8h) : 40 hours/day")
    print(f"    Overload factor     : {sum(times)/40:.0f}× capacity")
    print(f"    This is why Q-GUARD optimization matters! 🎯")

    print(f"\n{'='*80}")
    print(f"  Files saved to: {OUTPUT_DIR}/")
    for f in sorted(Path(OUTPUT_DIR).glob("*.csv")):
        size_kb = f.stat().st_size / 1024
        print(f"    📄 {f.name:<35} {size_kb:>8.1f} KB")
    print(f"{'='*80}\n")


if __name__ == "__main__":
    main()
