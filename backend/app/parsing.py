"""Parse CSV / JSON / TXT logs and normalize them to one event structure."""
import json, re
from io import StringIO
import pandas as pd

KNOWN = {"auth_failure", "auth_success", "priv_change", "cloud_iam", "cloud_list", "process", "data_transfer", "file_access", "fw_deny", "fw_allow"}
CLASSIFY = [
    (r"(fail|invalid|denied).*(login|logon|auth|password)|4625", "auth_failure"),
    (r"iam|policy|role", "cloud_iam"),
    (r"sudo|usermod|group|privilege|4728|4732", "priv_change"),
    (r"(login|logon|auth|sign).*success|signed in|4624|accepted", "auth_success"),
    (r"powershell|cmd\.exe|-enc|process", "process"),
    (r"upload|download|transfer|outbound|exfil|getobject", "data_transfer"),
    (r"read|open|access|smb|share", "file_access"),
    (r"deny|block|drop", "fw_deny"),
]
ALIASES = {
    "ts": ["timestamp", "time", "@timestamp", "ts", "date"],
    "source": ["source", "system", "src", "log_source"],
    "event_type": ["event_type", "type", "action"],
    "user": ["user", "username", "account", "user_id"],
    "ip": ["ip", "src_ip", "source_ip", "client_ip"],
    "host": ["host", "device", "device_id", "hostname"],
    "description": ["message", "description", "msg", "event"],
    "bytes": ["bytes", "bytes_out"],
}


def read_records(filename: str, text: str) -> list[dict]:
    text = text.strip()
    if filename.lower().endswith(".json") or text[:1] in "[{":
        data = json.loads(text)
        return data if isinstance(data, list) else data.get("events") or data.get("records") or [data]
    if filename.lower().endswith(".csv"):
        return pd.read_csv(StringIO(text), dtype=str).fillna("").to_dict("records")
    out = []
    for line in text.splitlines():
        m = re.match(r"^(\S+)\s+(.*)$", line)
        if not m:
            continue
        rec = {"timestamp": m.group(1)}
        rest = m.group(2)
        for k, v in re.findall(r'(\w+)=("[^"]*"|\S+)', rest):
            rec[k] = v.strip('"')
        rec["message"] = re.sub(r'(\w+)=("[^"]*"|\S+)', "", rest).strip()
        out.append(rec)
    return out


def _pick(rec: dict, keys: list[str]):
    return next((rec[k] for k in keys if rec.get(k) not in (None, "")), "")


def normalize(records: list[dict], filename: str = "upload"):
    """Returns (DataFrame, skipped_count). Original record kept verbatim in `raw`."""
    rows, skipped = [], 0
    for rec in records:
        ts = pd.to_datetime(_pick(rec, ALIASES["ts"]), utc=True, errors="coerce")
        if pd.isna(ts):
            skipped += 1
            continue
        desc = str(_pick(rec, ALIASES["description"]))
        etype = str(_pick(rec, ALIASES["event_type"]))
        if etype not in KNOWN:
            blob, etype = f"{etype} {desc}", "other"
            for pat, t in CLASSIFY:
                if re.search(pat, blob, re.I):
                    etype = t
                    break
        try:
            nbytes = int(float(_pick(rec, ALIASES["bytes"]) or 0))
        except ValueError:
            nbytes = 0
        rows.append(dict(ts=ts, source=str(_pick(rec, ALIASES["source"]) or filename), event_type=etype,
                         user=str(_pick(rec, ALIASES["user"])), ip=str(_pick(rec, ALIASES["ip"])),
                         host=str(_pick(rec, ALIASES["host"])), description=desc, bytes=nbytes,
                         raw=json.dumps(rec, default=str)))
    df = pd.DataFrame(rows)
    if df.empty:
        return df, skipped
    df = df.sort_values("ts").reset_index(drop=True)
    df["id"] = [f"EVT-{i + 1:03d}" for i in range(len(df))]
    return df, skipped
