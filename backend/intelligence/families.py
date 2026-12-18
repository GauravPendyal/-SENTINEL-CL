"""Reference catalog of 20 malware families with behavioral summaries and MITRE ATT&CK links."""

from __future__ import annotations

import json
from typing import Any, Dict, List

from sqlalchemy.orm import Session

from ..models import MalwareFamily

FAMILY_CATALOG: List[Dict[str, Any]] = [
    {"name": "Ransomware-A", "cat": "Ransomware", "icon": "🔒", "color": "#EF4444", "task_order": 1,
     "desc": "Encrypts user files and demands payment for decryption key.",
     "behavior": "File encryption, ransom note creation, shadow copy deletion.",
     "example": "WannaCry, LockBit", "mitre": ["T1486", "T1490"]},
    {"name": "Ransomware-B", "cat": "Ransomware", "icon": "🔐", "color": "#EF4444", "task_order": 1,
     "desc": "Advanced ransomware with double extortion capability.",
     "behavior": "Data exfiltration before encryption, C2 communication.",
     "example": "REvil, BlackCat", "mitre": ["T1486", "T1041"]},
    {"name": "Trojan-C", "cat": "Trojan", "icon": "🐴", "color": "#F59E0B", "task_order": 1,
     "desc": "Disguises as legitimate software to gain system access.",
     "behavior": "Hidden execution, backdoor installation, credential theft.",
     "example": "Emotet, Zeus", "mitre": ["T1204", "T1055"]},
    {"name": "Trojan-D", "cat": "Trojan", "icon": "🎭", "color": "#F59E0B", "task_order": 1,
     "desc": "Banking trojan targeting financial credentials.",
     "behavior": "Browser injection, keylogging, form grabbing.",
     "example": "TrickBot, Dridex", "mitre": ["T1055", "T1056.001"]},
    {"name": "Worm-E", "cat": "Worm", "icon": "🪱", "color": "#8B5CF6", "task_order": 1,
     "desc": "Self-replicating malware that spreads across networks.",
     "behavior": "Network scanning, self-propagation, exploit deployment.",
     "example": "Conficker, Stuxnet", "mitre": ["T1210", "T1570"]},
    {"name": "Spyware-F", "cat": "Spyware", "icon": "👁", "color": "#0EA5E9", "task_order": 1,
     "desc": "Silently monitors user activity and exfiltrates data.",
     "behavior": "Keylogging, screenshot capture, microphone access.",
     "example": "FinFisher, Pegasus", "mitre": ["T1056.001", "T1113"]},
    {"name": "Adware-G", "cat": "Adware", "icon": "📢", "color": "#10B981", "task_order": 1,
     "desc": "Displays unwanted ads and collects browsing data.",
     "behavior": "Browser hijacking, popup generation, tracking.",
     "example": "Fireball, DollarRevenue", "mitre": ["T1176"]},
    {"name": "Rootkit-H", "cat": "Rootkit", "icon": "🦷", "color": "#6366F1", "task_order": 1,
     "desc": "Hides malicious processes and maintains persistent access.",
     "behavior": "Kernel manipulation, process hiding, privilege escalation.",
     "example": "TDSS, ZeroAccess", "mitre": ["T1014", "T1547.001"]},
    {"name": "Backdoor-I", "cat": "Backdoor", "icon": "🚪", "color": "#EC4899", "task_order": 1,
     "desc": "Provides unauthorized remote access to the system.",
     "behavior": "Remote shell, file transfer, command execution.",
     "example": "NetCat, SubSeven", "mitre": ["T1059", "T1071.001"]},
    {"name": "Keylogger-J", "cat": "Spyware", "icon": "⌨️", "color": "#0EA5E9", "task_order": 1,
     "desc": "Records keystrokes to steal passwords and sensitive data.",
     "behavior": "Input capture, clipboard monitoring, screenshot logging.",
     "example": "Ardamax, Refog", "mitre": ["T1056.001", "T1115"]},
    {"name": "Dropper-K", "cat": "Dropper", "icon": "💧", "color": "#F97316", "task_order": 2,
     "desc": "Installs other malware components on the system.",
     "behavior": "Payload decryption, installation, self-deletion.",
     "example": "TrojanDropper, Upatre", "mitre": ["T1105", "T1027"]},
    {"name": "Banker-L", "cat": "Trojan", "icon": "💰", "color": "#F59E0B", "task_order": 3,
     "desc": "Steals banking credentials and financial information.",
     "behavior": "Web injection, transaction hijacking, OTP interception.",
     "example": "Carbanak, Gozi", "mitre": ["T1185", "T1555"]},
    {"name": "RAT-M", "cat": "RAT", "icon": "🐀", "color": "#94A3B8", "task_order": 4,
     "desc": "Remote Access Trojan giving full control to attacker.",
     "behavior": "Remote desktop, webcam access, file management.",
     "example": "DarkComet, NanoCore", "mitre": ["T1219", "T1071.001"]},
    {"name": "Miner-N", "cat": "Miner", "icon": "⛏", "color": "#84CC16", "task_order": 5,
     "desc": "Uses system resources to mine cryptocurrency.",
     "behavior": "CPU/GPU hijacking, network throttling, persistence.",
     "example": "XMRig, WannaMine", "mitre": ["T1496"]},
    {"name": "Botnet-O", "cat": "Botnet", "icon": "🤖", "color": "#6366F1", "task_order": 6,
     "desc": "Enslaves machines for DDoS attacks or spam campaigns.",
     "behavior": "C2 registration, DDoS execution, spam relay.",
     "example": "Mirai, Necurs", "mitre": ["T1498", "T1071"]},
    {"name": "Exploit-P", "cat": "Exploit", "icon": "💥", "color": "#EF4444", "task_order": 7,
     "desc": "Exploits software vulnerabilities to execute code.",
     "behavior": "Memory corruption, privilege escalation, shellcode injection.",
     "example": "EternalBlue, BlueKeep", "mitre": ["T1203", "T1068"]},
    {"name": "Stealer-Q", "cat": "Stealer", "icon": "🦝", "color": "#F97316", "task_order": 8,
     "desc": "Extracts credentials, cookies, and sensitive files.",
     "behavior": "Browser data theft, crypto wallet extraction, FTP credentials.",
     "example": "RedLine, Vidar", "mitre": ["T1555.003", "T1552"]},
    {"name": "Loader-R", "cat": "Dropper", "icon": "📦", "color": "#F97316", "task_order": 9,
     "desc": "Downloads and executes additional malicious payloads.",
     "behavior": "HTTP download, payload execution, anti-analysis.",
     "example": "Smoke Loader, GuLoader", "mitre": ["T1105", "T1622"]},
    {"name": "Fileless-S", "cat": "Fileless", "icon": "👻", "color": "#8B5CF6", "task_order": 10,
     "desc": "Operates entirely in memory without writing to disk.",
     "behavior": "PowerShell abuse, living-off-the-land, registry persistence.",
     "example": "PowerSploit, Cobalt Strike", "mitre": ["T1059.001", "T1620"]},
    {"name": "Polymorphic-T", "cat": "Advanced", "icon": "🔮", "color": "#EC4899", "task_order": 11,
     "desc": "Changes its code signature on each infection to evade detection.",
     "behavior": "Code mutation, encryption layer rotation, signature evasion.",
     "example": "Storm Worm, Virut", "mitre": ["T1027.002", "T1406"]},
]


def seed_malware_families(db: Session) -> None:
    """Ensure the 20 reference malware families exist in the database."""
    existing = {row.name for row in db.query(MalwareFamily.name).all()}
    added = False
    for fam in FAMILY_CATALOG:
        if fam["name"] not in existing:
            db.add(
                MalwareFamily(
                    name=fam["name"],
                    category=fam["cat"],
                    icon=fam["icon"],
                    color=fam["color"],
                    description=fam["desc"],
                    behavior=fam["behavior"],
                    examples=fam["example"],
                    mitre_techniques_json=json.dumps(fam["mitre"]),
                    task_order=fam["task_order"],
                )
            )
            added = True
    if added:
        db.commit()
