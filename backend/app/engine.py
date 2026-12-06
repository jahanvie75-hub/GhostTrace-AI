"""Analysis engine: rules + Isolation Forest anomaly scoring, entity correlation, NetworkX chain, explainable narrative.
If scikit-learn cannot run (too few events or an error) the engine falls back to rules only and says so."""
import ipaddress
import numpy as np
import pandas as pd
import networkx as nx

STAGES = {"auth_failure": "Initial Access", "auth_success": "Initial Access", "process": "Unusual Account Activity",
          "priv_change": "Unexpected Privilege Change", "cloud_iam": "Unexpected Privilege Change",
          "file_access": "Suspicious Internal Access", "cloud_list": "Suspicious Internal Access",
          "data_transfer": "Unusual Data Transfer"}
ORDER = ["Initial Access", "Unusual Account Activity", "Unexpected Privilege Change", "Suspicious Internal Access", "Unusual Data Transfer"]
INFRA = {"AUTH-GW", "FW-EDGE"}


def is_private(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return True  # unparsable values are not treated as external


def severity(s: int) -> str:
    return "Critical" if s >= 80 else "High" if s >= 60 else "Medium" if s >= 40 else "Low"


def _ml_outliers(df: pd.DataFrame) -> tuple[set[int], str]:
    if len(df) < 20:
        return set(), "rules only (fewer than 20 events for Isolation Forest)"
    try:
        from sklearn.ensemble import IsolationForest
        hour = df.ts.dt.hour.to_numpy()
        X = np.column_stack([hour, (hour >= 22) | (hour < 5), np.log1p(df.bytes), df.ip.map(is_private).astype(int),
                             df.event_type.astype("category").cat.codes, df.groupby(["user", "ip"]).ts.transform("count")])
        model = IsolationForest(n_estimators=200, contamination=0.08, random_state=7).fit(X)
        return {i for i, p in enumerate(model.predict(X)) if p == -1}, "rules + Isolation Forest (scikit-learn)"
    except Exception as exc:  # deterministic fallback
        return set(), f"rules only (Isolation Forest unavailable: {type(exc).__name__})"


def analyze(df: pd.DataFrame, threshold: int = 40, use_ml: bool = True) -> dict:
    df = df.sort_values("ts").reset_index(drop=True).copy()
    outliers, engine = _ml_outliers(df) if use_ml else (set(), "rules only")
    ext_ok = df[df.event_type == "auth_success"].groupby("user").ip.apply(list).to_dict()
    mu, sd = df.bytes[df.bytes > 0].mean(), (df.bytes[df.bytes > 0].std(ddof=0) or 1)
    scores, reasons = [], []
    for i, e in df.iterrows():
        s, why = 0, []

        def add(n, text):
            nonlocal s
            s += n
            why.append(text)

        h = e.ts.hour
        if e.event_type == "auth_failure":
            n = int(((df.event_type == "auth_failure") & (df.user == e.user) & (df.ip == e.ip) & ((df.ts - e.ts).abs() < pd.Timedelta("1h"))).sum())
            add(35, f"Burst of {n} failed logins for {e.user or 'account'} from {e.ip} within 1 hour") if n >= 3 else add(5, "Isolated failed login")
        if e.event_type == "auth_success" and e.user and not is_private(e.ip) and ext_ok.get(e.user, []).count(e.ip) == 1:
            add(40, f"First observed external source ({e.ip}) for {e.user}")
            prev = int(((df.index < i) & (df.event_type == "auth_failure") & (df.user == e.user) & (df.ip == e.ip)).sum())
            if prev >= 3:
                add(25, f"Success follows {prev} failures from same address")
        if e.event_type == "priv_change": add(45, "Privilege or group membership change")
        if e.event_type == "cloud_iam": add(45, "Cloud IAM permission change (administrator-level)")
        if e.event_type == "process" and "-enc" in e.description.lower(): add(40, "PowerShell launched with encoded command")
        if e.event_type == "file_access" and pd.Series([e.description]).str.contains(r"\d{3,}\s+files").iloc[0]: add(30, "Bulk file read well above normal volume")
        if e.event_type == "cloud_list": add(25, "Cloud storage enumeration")
        if e.bytes > 0:
            z = (e.bytes - mu) / sd
            if e.bytes > 5e8 or z > 2.5: add(50, f"Unusual transfer size {e.bytes / 1e9:.1f} GB (z-score {z:.1f})")
            if e.ip and not is_private(e.ip): add(10, "Destination is an external address")
        if i in outliers and s > 0: add(10, "Isolation Forest flagged this event as an outlier")
        if s > 0 and (h >= 22 or h < 5): add(15, f"Off-hours activity ({h:02d}:00 UTC)")
        if e.event_type == "fw_deny": add(8, "Blocked inbound connection")
        scores.append(min(100, s)); reasons.append(why)
    df["score"], df["reasons"] = scores, reasons
    df["severity"] = df.score.map(severity)
    df["suspicious"] = df.score >= threshold
    df["stage"] = df.event_type.map(lambda t: STAGES.get(t, "Unusual Account Activity"))
    sus = df[df.suspicious].reset_index(drop=True)

    links = []
    for j, b in sus.iterrows():
        cand = []
        for i in range(j):
            a = sus.iloc[i]
            dt = (b.ts - a.ts).total_seconds() / 3600
            if dt > 8: continue
            shared = [f"{k} {a[k]}" for k in ("user", "ip", "host") if a[k] and a[k] == b[k] and a[k] not in INFRA]
            if not shared: continue
            conf = 40 + 15 * len(shared) + (15 if dt < 1 else 8 if dt < 4 else 0) + (10 if ORDER.index(b.stage) >= ORDER.index(a.stage) else 0) if b.stage in ORDER and a.stage in ORDER else 50
            cand.append(dict(source_event=a.id, target_event=b.id, shared=shared, confidence=min(95, conf)))
        links += sorted(cand, key=lambda x: -x["confidence"])[:2]

    G = nx.Graph(); G.add_nodes_from(sus.id)
    G.add_edges_from((l["source_event"], l["target_event"]) for l in links)
    comps = sorted(nx.connected_components(G), key=len, reverse=True)
    chain_ids = set(comps[0]) if comps and len(comps[0]) > 1 else set()
    chain = sus[sus.id.isin(chain_ids)]
    links = [l for l in links if l["source_event"] in chain_ids and l["target_event"] in chain_ids]
    conf = {i: round(np.mean([l["confidence"] for l in links if i in (l["source_event"], l["target_event"])])) for i in chain_ids}
    df["confidence"] = df.id.map(conf).fillna(0).astype(int)

    ents, edges = {}, {}
    for _, e in sus.iterrows():
        keys = []
        if e.user: keys.append((f"user:{e.user}", e.user, "User"))
        if e.host: keys.append((f"host:{e.host}", e.host, "Cloud service" if e.host.startswith("cloud:") else "Workstation" if e.host[:2] in ("WS", "LT", "PC") else "Server"))
        if e.ip: keys.append((f"ip:{e.ip}", e.ip, "IP address"))
        for k, n, t in keys:
            o = ents.setdefault(k, dict(id=k, name=n, type=t, risk=0, events=[])); o["risk"] = max(o["risk"], int(e.score)); o["events"].append(e.id)
        for x in range(len(keys)):
            for y in range(x + 1, len(keys)):
                edges.setdefault(tuple(sorted((keys[x][0], keys[y][0]))), dict(source=keys[x][0], target=keys[y][0], events=[]))["events"].append(e.id)

    evidence = [dict(id=f"EV-{i + 1:03d}", event_id=e.id, source=e.source, ts=e.ts, relevance=int(e.score),
                     confidence=int(df.loc[df.id == e.id, "confidence"].iloc[0] or 50),
                     type="Network flow record" if e.event_type == "data_transfer" else "Authentication / audit log" if e.event_type.startswith(("auth", "priv")) else "System log record",
                     description="; ".join(e.reasons), raw=e.get("raw", "")) for i, e in sus.iterrows()]
    mx, av = (sus.score.max(), sus.score.mean()) if len(sus) else (0, 0)
    stages = [s for s in ORDER if s in set(chain.stage)]
    risk = int(min(100, round(.4 * mx + .2 * av + 4 * len(chain) + 6 * len(stages))))
    level = "Critical" if risk >= 85 else "High" if risk >= 65 else "Medium" if risk >= 35 else "Low"
    return dict(engine=engine, df=df, chain=list(chain.id), stages=stages, links=links, entities=list(ents.values()),
                edges=list(edges.values()), evidence=evidence, risk_score=risk, risk_level=level,
                narrative=narrate(chain, stages, links))


def narrate(chain: pd.DataFrame, stages: list[str], links: list[dict]) -> dict:
    if chain.empty:
        return dict(summary="No connected suspicious sequence was found. Isolated anomalies may exist but nothing links them across systems.",
                    confidence="Low confidence that an attack occurred", uncertainty="Absence of linked events does not prove absence of an attack.",
                    missing_evidence=["Endpoint telemetry for all hosts", "Longer historical baseline"], recommendations=["Keep monitoring failed-login sources", "Review flagged events for context"])
    users = sorted({u for u in chain.user if u})
    exfil = (chain.event_type == "data_transfer").any()
    avg = round(np.mean([l["confidence"] for l in links])) if links else 0
    summary = (f"Between {chain.ts.min():%H:%M} and {chain.ts.max():%H:%M} UTC, {len(chain)} suspicious events across {chain.source.nunique()} systems were linked "
               f"through shared {'account ' + ', '.join(users) + ', ' if users else ''}hosts and addresses. The pattern covers {len(stages)} of 5 stages "
               f"({', '.join(s.lower() for s in stages)}) and is consistent with a possible account compromise{' followed by data leaving the network' if exfil else ''}. "
               "This is a hypothesis supported by the evidence, not a confirmed breach.")
    return dict(summary=summary, confidence=f"Average relationship confidence {avg}% across {len(links)} links",
                uncertainty="Links are inferred from shared entities and timing; benign explanations (e.g. an authorized after-hours task) cannot be excluded without confirmation.",
                missing_evidence=["Endpoint (EDR) process tree to confirm what the encoded command did", "Content inspection of the outbound transfer; byte counts alone do not prove sensitive data left",
                                  "Ownership of the destination address and the account holder's travel or VPN history", "Cloud audit logs after the last observed event"],
                recommendations=["Disable or reset the affected account and revoke active sessions and tokens", "Review and revert the group and IAM permission changes",
                                 "Block the external source and destination addresses at the firewall", "Isolate the affected workstation and server for forensic imaging",
                                 "Confirm with the account owner and data owners before declaring an incident", "Enable MFA and alerting on privilege changes and large outbound transfers"])
