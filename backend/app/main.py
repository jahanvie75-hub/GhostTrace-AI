"""GhostTrace AI API.  Run: uvicorn app.main:app --reload   (docs at /docs)"""
import io, json
from datetime import datetime, timezone
from pathlib import Path
from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from fastapi.staticfiles import StaticFiles
from . import db, engine, parsing, sample
from .schemas import Analysis, Evidence, Investigation, InvestigationSummary

app = FastAPI(title="GhostTrace AI", version="1.0.0", description="See the connections others miss.")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])
STORE: dict[str, dict] = {}
db.init()


def build(inv_id, name, description, source, simulated, df, threshold, filenames):
    res = engine.analyze(df, threshold)
    d = res.pop("df")
    events = [dict(id=r.id, ts=r.ts, source=r.source, event_type=r.event_type, user=r.user, ip=r.ip, host=r.host, description=r.description,
                   bytes=int(r.bytes), score=int(r.score), severity=r.severity, suspicious=bool(r.suspicious), stage=r.stage,
                   reasons=list(r.reasons), confidence=int(r.confidence), raw=r.raw) for r in d.itertuples()]
    res["events"] = events
    res["links"] = [dict(l) for l in res["links"]]
    meta = dict(id=inv_id, name=name, description=description, data_source=source, simulated=simulated, status="Active" if res["chain"] else "Closed",
                created_at=datetime.now(timezone.utc), events=len(d), suspicious=int(d.suspicious.sum()), risk_score=res["risk_score"], risk_level=res["risk_level"])
    db.persist(meta, d, res, filenames)
    STORE[inv_id] = dict(meta=meta, analysis=res)
    return STORE[inv_id]


def get(inv_id):
    if inv_id not in STORE:
        raise HTTPException(404, "Investigation not found")
    return STORE[inv_id]


@app.get("/api/health")
def health():
    return {"status": "operational", "version": "1.0.0", "database": "postgresql" if db.engine else "in-memory"}


@app.post("/api/investigations", response_model=Investigation)
async def create(name: str = Form(...), description: str = Form(""), data_source: str = Form("Mixed security logs"),
                 use_sample: bool = Form(False), threshold: int = Form(40), files: list[UploadFile] = File(default=[])):
    """Upload CSV/JSON/TXT logs, or set use_sample=true to load the simulated NexaTech scenario."""
    inv_id = f"INV-{2041 + len(STORE)}"
    if use_sample or not files:
        return build(inv_id, name, description, "Sample dataset (simulated)", True, sample.build(True), threshold, ["nexatech_sample (simulated)"])["meta"] | {"analysis": STORE[inv_id]["analysis"]}
    frames, skipped = [], 0
    for f in files:
        try:
            df, bad = parsing.normalize(parsing.read_records(f.filename, (await f.read()).decode("utf-8", "replace")), f.filename)
        except Exception as exc:
            raise HTTPException(422, f"Could not parse {f.filename}: {exc}. Use CSV, JSON or TXT with a timestamp field.")
        skipped += bad
        frames.append(df)
    import pandas as pd
    df = pd.concat([x for x in frames if not x.empty], ignore_index=True) if any(not x.empty for x in frames) else pd.DataFrame()
    if df.empty:
        raise HTTPException(422, "No valid events found. Each record needs a parsable timestamp (timestamp, time, @timestamp, ts or date).")
    df = df.sort_values("ts").reset_index(drop=True); df["id"] = [f"EVT-{i + 1:03d}" for i in range(len(df))]
    return build(inv_id, name, description, data_source, False, df, threshold, [f.filename for f in files])["meta"] | {"analysis": STORE[inv_id]["analysis"]}


@app.get("/api/investigations", response_model=list[InvestigationSummary])
def list_all():
    return [v["meta"] | {"analysis": None} for v in STORE.values()]


@app.get("/api/investigations/{inv_id}", response_model=Investigation)
def detail(inv_id: str):
    v = get(inv_id)
    return v["meta"] | {"analysis": v["analysis"]}


@app.get("/api/investigations/{inv_id}/timeline")
def timeline(inv_id: str, severity: str | None = None, q: str | None = None):
    a = get(inv_id)["analysis"]
    out = [e for e in a["events"] if e["suspicious"] and (not severity or e["severity"] == severity)
           and (not q or q.lower() in json.dumps(e, default=str).lower())]
    return {"observed_events": out, "inferred_links": a["links"]}


@app.get("/api/investigations/{inv_id}/graph")
def graph(inv_id: str):
    a = get(inv_id)["analysis"]
    return {"nodes": a["entities"], "edges": a["edges"]}


@app.get("/api/investigations/{inv_id}/evidence", response_model=list[Evidence])
def evidence(inv_id: str, min_relevance: int = 0):
    return [e for e in get(inv_id)["analysis"]["evidence"] if e["relevance"] >= min_relevance]


@app.get("/api/investigations/{inv_id}/report.json")
def report_json(inv_id: str):
    v = get(inv_id); a = v["analysis"]
    body = dict(product="GhostTrace AI", investigation=v["meta"], risk=dict(score=a["risk_score"], level=a["risk_level"]), narrative=a["narrative"],
                timeline=[e for e in a["events"] if e["id"] in a["chain"]], inferred_relationships=a["links"], evidence=a["evidence"])
    return Response(json.dumps(body, default=str, indent=2), media_type="application/json",
                    headers={"Content-Disposition": f'attachment; filename="{inv_id}-report.json"'})


@app.get("/api/investigations/{inv_id}/report.pdf")
def report_pdf(inv_id: str):
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer
    v = get(inv_id); a = v["analysis"]; m = v["meta"]; n = a["narrative"]; ss = getSampleStyleSheet()
    esc = lambda s: str(s).replace("&", "&amp;").replace("<", "&lt;")
    parts = [Paragraph("GhostTrace AI – Investigation Report", ss["Title"]), Paragraph(esc(f"{m['id']} · {m['name']}" + (" (simulated data)" if m["simulated"] else "")), ss["Normal"]),
             Paragraph("Executive summary", ss["Heading2"]), Paragraph(esc(n["summary"]), ss["Normal"]),
             Paragraph(esc(f"Risk {a['risk_score']}/100 ({a['risk_level']}). {n['confidence']}. {n['uncertainty']}"), ss["Normal"]),
             Paragraph("Reconstructed timeline (observed events)", ss["Heading2"])]
    parts += [Paragraph(esc(f"{e['ts']:%Y-%m-%d %H:%M} UTC – {e['stage']}: {e['description']} [{e['id']}]"), ss["Normal"]) for e in a["events"] if e["id"] in a["chain"]]
    parts += [Paragraph("Inferred relationships", ss["Heading2"])] + [Paragraph(esc(f"{l['source_event']} → {l['target_event']} ({l['confidence']}%, shared {', '.join(l['shared'])})"), ss["Normal"]) for l in a["links"]]
    parts += [Paragraph("Missing evidence", ss["Heading2"])] + [Paragraph("• " + esc(x), ss["Normal"]) for x in n["missing_evidence"]]
    parts += [Paragraph("Recommended defensive actions", ss["Heading2"])] + [Paragraph(f"{i}. " + esc(x), ss["Normal"]) for i, x in enumerate(n["recommendations"], 1)]
    buf = io.BytesIO(); SimpleDocTemplate(buf, pagesize=A4).build(parts)
    return Response(buf.getvalue(), media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="{inv_id}-report.pdf"'})


FRONT = Path(__file__).resolve().parents[2] / "frontend"
if FRONT.exists():
    app.mount("/", StaticFiles(directory=FRONT, html=True), name="frontend")
