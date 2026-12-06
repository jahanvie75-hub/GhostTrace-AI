from fastapi.testclient import TestClient
from app import engine, sample
from app.main import app


def test_attack_chain_found():
    r = engine.analyze(sample.build(True))
    assert r["risk_level"] in ("High", "Critical")
    assert len(r["chain"]) >= 8 and len(r["stages"]) == 5
    assert all(l["confidence"] <= 95 for l in r["links"])


def test_baseline_is_not_an_incident():
    r = engine.analyze(sample.build(False))
    assert r["risk_level"] in ("Low", "Medium") and not r["chain"]


def test_api_flow():
    c = TestClient(app)
    inv = c.post("/api/investigations", data={"name": "t", "use_sample": "true"}).json()
    assert inv["suspicious"] > 0
    assert c.get(f"/api/investigations/{inv['id']}/graph").json()["nodes"]
    assert c.get(f"/api/investigations/{inv['id']}/report.pdf").content.startswith(b"%PDF")
    logs = b'timestamp,source,message,user,ip\n2026-11-18T01:00:00Z,Auth,Failed login password,bob,1.2.3.4\nbad,row,x,y,z\n'
    r = c.post("/api/investigations", data={"name": "u"}, files={"files": ("a.csv", logs, "text/csv")})
    assert r.status_code == 200 and r.json()["events"] == 1
