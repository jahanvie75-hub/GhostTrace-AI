"""Built-in NexaTech Solutions scenario. Every record is fictional and simulated."""
import random
from datetime import datetime, timedelta, timezone
import pandas as pd

DAY = datetime(2026, 11, 18, tzinfo=timezone.utc)
USERS = [("mross", "WS-101"), ("akhan", "WS-102"), ("tlopez", "WS-103"), ("dchen", "WS-104"), ("jlee", "WS-114")]


def build(attack: bool = True, seed: int = 7) -> pd.DataFrame:
    r, rows = random.Random(seed), []

    def add(h, m, source, etype, user, ip, host, desc, nbytes=0):
        rows.append(dict(ts=DAY + timedelta(hours=h, minutes=m), source=source, event_type=etype, user=user,
                         ip=ip, host=host, description=desc, bytes=int(nbytes), simulated=True))

    for i in range(26):
        u, ws = USERS[i % 5]
        h, m, ip = 8 + int(r.random() * 10), int(r.random() * 60), f"10.20.4.{100 + i % 5}"
        k = i % 4
        if k == 0: add(h, m, "Authentication", "auth_success", u, ip, "AUTH-GW", f"{u} signed in from office network")
        elif k == 1: add(h, m, "Firewall", "fw_allow", "", ip, "FW-EDGE", "HTTPS session allowed to saas.example.com", r.random() * 4e6)
        elif k == 2: add(h, m, "Linux Server", "file_access", u, ip, "SRV-APP01", f"{u} read 12 files in /srv/app/shared")
        else: add(h, m, "Windows Workstation", "process", u, ip, ws, f"{u} launched outlook.exe")
    add(11, 3, "Authentication", "auth_failure", "akhan", "10.20.4.102", "AUTH-GW", "Single failed password attempt (typo)")
    if not attack:
        for i in range(5):
            add(13, 10 + i * 2, "Authentication", "auth_failure", "akhan", "192.0.2.9", "AUTH-GW", "Failed password attempt from external address")
        add(13, 30, "Firewall", "fw_deny", "", "192.0.2.9", "FW-EDGE", "Inbound connection blocked by policy")
        return finish(rows)
    for i in range(6):
        add(2, 14 + i * 3, "Authentication", "auth_failure", "jlee", "203.0.113.45", "AUTH-GW", "Failed password attempt for jlee from external address")
    add(2, 33, "Authentication", "auth_success", "jlee", "203.0.113.45", "AUTH-GW", "jlee signed in from a never-before-seen external address")
    add(2, 35, "Firewall", "fw_allow", "", "203.0.113.45", "FW-EDGE", "VPN session established for jlee from 203.0.113.45")
    add(2, 41, "Windows Workstation", "process", "jlee", "10.20.4.114", "WS-114", "powershell.exe launched with encoded command (-enc) by jlee")
    add(2, 52, "Linux Server", "priv_change", "jlee", "10.20.4.114", "SRV-DB01", "jlee added to group sudo on SRV-DB01 (usermod)")
    add(3, 5, "Cloud Activity", "cloud_iam", "jlee", "203.0.113.45", "cloud:aws-iam", "AttachUserPolicy AdministratorAccess to jlee")
    add(3, 12, "Linux Server", "file_access", "jlee", "10.20.4.114", "SRV-FILE02", "jlee read 1,842 files in /finance/archive")
    add(3, 20, "Cloud Activity", "cloud_list", "jlee", "203.0.113.45", "cloud:s3-backups", "ListBuckets and ListObjects on nexatech-backups")
    add(3, 48, "Firewall", "data_transfer", "", "198.51.100.77", "SRV-FILE02", "Outbound transfer from SRV-FILE02 to 198.51.100.77", 2.4e9)
    add(3, 55, "Cloud Activity", "data_transfer", "jlee", "203.0.113.45", "cloud:s3-backups", "GetObject of nexatech-backups archive", 3.1e9)
    add(2, 20, "Firewall", "fw_deny", "", "192.0.2.9", "FW-EDGE", "Inbound connection blocked by policy")
    return finish(rows)


def finish(rows):
    df = pd.DataFrame(rows).sort_values("ts").reset_index(drop=True)
    df["id"] = [f"EVT-{i + 1:03d}" for i in range(len(df))]
    df["raw"] = df.apply(lambda x: x.drop(["raw"], errors="ignore").to_json(date_format="iso"), axis=1)
    return df
