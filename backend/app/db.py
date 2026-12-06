"""Optional PostgreSQL persistence. Active only when DATABASE_URL is set; otherwise the API keeps data in memory."""
import json, os
from pathlib import Path
from sqlalchemy import create_engine, text

URL = os.getenv("DATABASE_URL")  # e.g. postgresql+psycopg://ghost:ghost@localhost:5432/ghosttrace
engine = create_engine(URL, pool_pre_ping=True) if URL else None


def init():
    if engine:
        with engine.begin() as c:
            c.exec_driver_sql((Path(__file__).parent.parent / "sql" / "schema.sql").read_text())


def persist(inv: dict, df, result: dict, filenames: list[str]):
    if not engine:
        return
    j = lambda v: json.dumps(v, default=str)
    with engine.begin() as c:
        c.execute(text("INSERT INTO investigations(id,name,description,data_source,simulated,status) VALUES(:i,:n,:d,:s,:m,:t)"),
                  dict(i=inv["id"], n=inv["name"], d=inv["description"], s=inv["data_source"], m=inv["simulated"], t=inv["status"]))
        for f in filenames:
            c.execute(text("INSERT INTO data_sources(investigation_id,filename,records_total) VALUES(:i,:f,:n)"), dict(i=inv["id"], f=f, n=len(df)))
        for _, e in df.iterrows():
            c.execute(text("INSERT INTO security_events(investigation_id,id,ts,source_system,event_type,user_id,ip_address,device_id,description,bytes,score,severity,suspicious,stage,reasons,raw_record) "
                           "VALUES(:i,:id,:ts,:src,:t,:u,:ip,:h,:d,:b,:sc,:sv,:su,:st,CAST(:r AS JSONB),:raw)"),
                      dict(i=inv["id"], id=e.id, ts=e.ts.to_pydatetime(), src=e.source, t=e.event_type, u=e.user, ip=e.ip, h=e.host, d=e.description,
                           b=int(e.bytes), sc=int(e.score), sv=e.severity, su=bool(e.suspicious), st=e.stage, r=j(e.reasons), raw=e.raw))
        for n in result["entities"]:
            c.execute(text("INSERT INTO entities VALUES(:i,:id,:n,:t,:r)"), dict(i=inv["id"], id=n["id"], n=n["name"], t=n["type"], r=n["risk"]))
        for l in result["links"]:
            c.execute(text("INSERT INTO event_relationships(investigation_id,source_event,target_event,shared,confidence) VALUES(:i,:a,:b,CAST(:s AS JSONB),:c)"),
                      dict(i=inv["id"], a=l["source_event"], b=l["target_event"], s=j(l["shared"]), c=l["confidence"]))
        for v in result["evidence"]:
            c.execute(text("INSERT INTO evidence VALUES(:i,:id,:e,:s,:ts,:t,:d,:r,:c,:raw)"),
                      dict(i=inv["id"], id=v["id"], e=v["event_id"], s=v["source"], ts=v["ts"], t=v["type"], d=v["description"], r=v["relevance"], c=v["confidence"], raw=v["raw"]))
        n = result["narrative"]
        c.execute(text("INSERT INTO risk_assessments(investigation_id,risk_score,risk_level,engine,summary,missing_evidence,recommendations) VALUES(:i,:s,:l,:e,:m,CAST(:x AS JSONB),CAST(:r AS JSONB))"),
                  dict(i=inv["id"], s=result["risk_score"], l=result["risk_level"], e=result["engine"], m=n["summary"], x=j(n["missing_evidence"]), r=j(n["recommendations"])))
