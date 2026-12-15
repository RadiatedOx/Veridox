from contextlib import asynccontextmanager
from fastapi import FastAPI, Form, HTTPException
from fastapi.responses import HTMLResponse, PlainTextResponse, JSONResponse
from db import (
    init_db, save_scan, store_code_chunks,
    get_all_scans, get_scan_by_id, update_scan_status, get_dashboard_metrics
)
from github_client import fetch_github_repo, get_simulated_vulnerable_repo
from scanner import scan_dependencies_osv, scan_python_files_ast
from agent_graph import veridox_graph
from aws_storage import archive_audit_to_s3



@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield

app = FastAPI(
    title="Veridox — Autonomous DevSecOps & Vulnerability Remediation Engine",
    description="Stateful multi-agent LangGraph security scanner, OSV.dev CVE auditor, and hybrid RAG patch generator.",
    version="1.0.0",
    lifespan=lifespan
)

@app.get("/", response_class=HTMLResponse)
def serve_console():
    with open("index.html", "r", encoding="utf-8") as f:
        return f.read()

def _compute_grade(findings):
    if not findings:
        return "A+", 5
    score = 0
    for f in findings:
        sev = f.get("severity", "MEDIUM")
        score += 32 if sev == "CRITICAL" else 18 if sev == "HIGH" else 8
    risk_score = min(100, score)
    grade = "F" if risk_score >= 80 else "D" if risk_score >= 60 else "C" if risk_score >= 40 else "B"
    return grade, risk_score

async def _run_full_audit(repo_payload: dict):
    repo_name = repo_payload["repo_name"]
    repo_url = repo_payload["repo_url"]
    files = repo_payload["files"]

    if not files:
        raise HTTPException(status_code=400, detail="No Python files or requirements.txt found in repository.")

    # 1. Deterministic Security & Supply-Chain Scans
    req_text = files.get("requirements.txt", "")
    cve_findings = await scan_dependencies_osv(req_text)
    ast_findings = scan_python_files_ast(files)
    all_findings = cve_findings + ast_findings

    initial_trace = [
        {
            "agent": "OSV_SupplyChain_Auditor",
            "status": "COMPLETED",
            "detail": f"Queried OSV.dev vulnerability database; detected {len(cve_findings)} package CVE(s)."
        },
        {
            "agent": "AST_Static_Analyzer",
            "status": "COMPLETED",
            "detail": f"Parsed Python ASTs & secret signatures across {len(files)} files; detected {len(ast_findings)} code issue(s)."
        }
    ]

    # 2. Run Stateful Cyclic LangGraph Multi-Agent Pipeline
    final_state = veridox_graph.invoke({
        "repo_name": repo_name,
        "files": files,
        "findings": all_findings,
        "chunks": [],
        "patched_files": {},
        "patch_diff": "",
        "executive_summary": "",
        "verification_passed": False,
        "retry_count": 0,
        "verifier_error": "",
        "agent_trace": initial_trace
    })

    archive_audit_to_s3(repo_name, final_state["patch_diff"], all_findings)

    grade, risk_score = _compute_grade(all_findings)
    saved = save_scan(
        repo_name=repo_name,
        repo_url=repo_url,
        grade=grade,
        risk_score=risk_score,
        cve_count=len(cve_findings),
        vuln_count=len(ast_findings),
        findings=all_findings,
        patch_diff=final_state["patch_diff"],
        executive_summary=final_state["executive_summary"],
        agent_trace=final_state["agent_trace"]
    )
    if final_state.get("chunks"):
        store_code_chunks(saved["id"], final_state["chunks"])

    return saved

@app.post("/scan/github")
async def scan_github(repo_url: str = Form(...)):
    try:
        repo_payload = await fetch_github_repo(repo_url)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return await _run_full_audit(repo_payload)

@app.post("/scan/simulate")
async def scan_simulated_repo():
    repo_payload = get_simulated_vulnerable_repo()
    return await _run_full_audit(repo_payload)

@app.post("/scan/snippet")
async def scan_code_snippet(
    filename: str = Form("snippet.py"),
    code: str = Form(...)
):
    """Audits and auto-patches a directly pasted Python file or requirements.txt snippet."""
    repo_payload = {
        "repo_name": f"ad-hoc/{filename.strip() or 'snippet.py'}",
        "repo_url": "https://github.com",
        "files": {filename.strip() or "snippet.py": code}
    }
    return await _run_full_audit(repo_payload)


@app.get("/scans")
def list_scans():
    return {"scans": get_all_scans()}

@app.get("/scans/{scan_id}")
def scan_detail(scan_id: int):
    scan = get_scan_by_id(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan

@app.patch("/scans/{scan_id}/approve")
def approve_patch(scan_id: int):
    update_scan_status(scan_id, "APPROVED")
    return {"id": scan_id, "status": "APPROVED"}

@app.patch("/scans/{scan_id}/reject")
def reject_patch(scan_id: int):
    update_scan_status(scan_id, "REJECTED")
    return {"id": scan_id, "status": "REJECTED"}

@app.get("/metrics")
def metrics():
    return get_dashboard_metrics()

@app.get("/scans/{scan_id}/export/patch", response_class=PlainTextResponse)
def export_patch(scan_id: int):
    scan = get_scan_by_id(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    diff_content = scan.get("patch_diff") or "# No changes required — repository passed clean.\n"
    return PlainTextResponse(
        content=diff_content,
        headers={"Content-Disposition": f"attachment; filename=veridox_fix_{scan_id}.patch"}
    )

@app.get("/scans/{scan_id}/export/report", response_class=PlainTextResponse)
def export_markdown_report(scan_id: int):
    scan = get_scan_by_id(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    findings = scan.get("findings_json") or []
    lines = [
        f"# Veridox Security Audit Report — `{scan['repo_name']}`",
        f"- **Security Grade:** `{scan['grade']}` (Risk Score: `{scan['risk_score']}/100`)",
        f"- **Status:** `{scan['status']}`",
        f"- **Executive Summary:** {scan['executive_summary']}",
        "\n## Detected Vulnerabilities & CVEs\n"
    ]
    for f in findings:
        lines.append(f"### [{f['severity']}] {f['title']} (`{f['cwe']}`)")
        lines.append(f"- **Location:** `{f['file']}` (Line {f['line']})")
        lines.append(f"- **Details:** {f['description']}\n")
    return PlainTextResponse(
        content="\n".join(lines),
        headers={"Content-Disposition": f"attachment; filename=veridox_audit_{scan_id}.md"}
    )

@app.get("/scans/{scan_id}/export/sarif")
def export_sarif(scan_id: int):
    """Exports industry-standard GitHub Code Scanning SARIF v2.1.0 JSON."""
    scan = get_scan_by_id(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    results = []
    for f in (scan.get("findings_json") or []):
        results.append({
            "ruleId": f.get("cwe", "VERIDOX-SEC"),
            "level": "error" if f.get("severity") in ("CRITICAL", "HIGH") else "warning",
            "message": {"text": f"{f.get('title')}: {f.get('description')}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.get("file", "unknown")},
                    "region": {"startLine": f.get("line", 1)}
                }
            }]
        })
    sarif = {
        "version": "2.1.0",
        "$schema": "https://schemastore.org",
        "runs": [{"tool": {"driver": {"name": "Veridox AppSec Engine", "version": "1.0.0"}}, "results": results}]
    }
    return JSONResponse(
        content=sarif,
        headers={"Content-Disposition": f"attachment; filename=veridox_sarif_{scan_id}.json"}
    )

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8080, reload=True)
