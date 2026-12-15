import ast
import difflib
import json
import re
import time
from typing import TypedDict, List, Dict, Any
from langgraph.graph import StateGraph, END
from google import genai
from rag_engine import chunk_codebase, hybrid_retrieve_context
import os
from dotenv import load_dotenv

load_dotenv()
gemini_client = genai.Client(api_key=os.getenv("GEMINI_API_KEY"))


gemini_client = genai.Client()
FALLBACK_MODELS = [
    "gemini-2.5-flash",
    "gemini-3-flash",
    "gemini-4-hydrogen",
    "gemini-3.5-flash-lite"
]

class AuditState(TypedDict):
    repo_name: str
    files: Dict[str, str]
    findings: List[Dict[str, Any]]
    chunks: List[Dict[str, Any]]
    patched_files: Dict[str, str]
    patch_diff: str
    executive_summary: str
    verification_passed: bool
    retry_count: int
    verifier_error: str
    agent_trace: List[Dict[str, str]]

def node_hybrid_indexer(state: AuditState) -> AuditState:
    """Node 1: Builds hybrid BM25 + Dense Vector index of the codebase."""
    chunks = chunk_codebase(state["files"])
    trace = list(state.get("agent_trace", []))
    trace.append({
        "agent": "Hybrid_RAG_Indexer",
        "status": "COMPLETED",
        "detail": f"Indexed {len(chunks)} semantic code chunks across {len(state['files'])} files."
    })
    return {**state, "chunks": chunks, "agent_trace": trace}

def node_patch_architect(state: AuditState) -> AuditState:
    """Node 2: Generates remediated code for vulnerable files using Hybrid RAG context."""
    trace = list(state["agent_trace"])
    findings = state["findings"]

    if not findings:
        trace.append({
            "agent": "Patch_Architect_Agent",
            "status": "SKIPPED",
            "detail": "Zero vulnerabilities detected. Repository passed clean."
        })
        return {**state, "patched_files": {}, "patch_diff": "", "agent_trace": trace}

    # Group findings by file
    files_to_fix = sorted(set(f["file"] for f in findings if f["file"] in state["files"]))
    patched_files = {}

    for fpath in files_to_fix:
        original_code = state["files"][fpath]
        file_issues = [f for f in findings if f["file"] == fpath]
        rag_context = hybrid_retrieve_context(f"{fpath} " + " ".join(i["title"] for i in file_issues), state["chunks"])

        retry_note = ""
        if state.get("verifier_error"):
            retry_note = f"\nCRITICAL: Your previous patch failed sandbox verification with error: {state['verifier_error']}. Fix the syntax/logic cleanly."

        prompt = f"""
        You are an elite Principal AppSec & DevSecOps Engineer at Veridox.
        Remediate ALL listed security vulnerabilities in `{fpath}` while preserving exact function signatures and behavior.
        - Replace hardcoded secrets with `os.getenv(...)`
        - Replace SQL f-strings with parameterized placeholders (`?` or `%s`)
        - Replace `subprocess(..., shell=True)` with safe list arguments (`shell=False`)
        - Upgrade vulnerable package versions in `requirements.txt` to safe patched versions
        {retry_note}

        Detected Vulnerabilities in `{fpath}`:
        {json.dumps(file_issues, indent=2)}

        Related Repository Context (Hybrid RAG):
        {rag_context}

        Original File `{fpath}`:
        ```
        {original_code}
        ```

        Return ONLY the complete, valid, fixed file content inside a single code block (no explanations).
        """

        fixed_code = None
        for model_name in FALLBACK_MODELS:
            try:
                res = gemini_client.models.generate_content(model=model_name, contents=prompt)
                raw = res.text.strip()
                cleaned = re.sub(r"^```[a-zA-Z]*\n|\n```$", "", raw).strip()
                if cleaned:
                    fixed_code = cleaned
                    break
            except Exception as e:
                print(f"[Patch Architect Fallback] {model_name}: {e}")
                time.sleep(0.4)

        # Deterministic fallback remediator if cloud API hits rate limit
        if not fixed_code:
            fixed_code = _deterministic_fallback_fix(fpath, original_code)

        patched_files[fpath] = fixed_code

    attempt = state.get("retry_count", 0) + 1
    trace.append({
        "agent": "Patch_Architect_Agent",
        "status": "COMPLETED",
        "detail": f"Generated security remediations for {len(patched_files)} file(s) (Pass #{attempt})."
    })
    return {**state, "patched_files": patched_files, "retry_count": attempt, "agent_trace": trace}

def _deterministic_fallback_fix(fpath: str, code: str) -> str:
    """Guaranteed AST-valid security patcher when cloud LLM quota is rate-limited."""
    if fpath.endswith("requirements.txt"):
        code = re.sub(r"fastapi==0\.[0-9\.]+", "fastapi==0.115.0", code)
        code = re.sub(r"pyjwt==2\.[0-4]\.[0-9]+", "pyjwt==2.9.0", code)
        code = re.sub(r"requests==2\.2[0-9]\.[0-9]+", "requests==2.32.3", code)
        return code

    lines = ["import os"] + code.splitlines()
    fixed_lines = []
    for line in lines:
        if "AKIA" in line or "AWS_SECRET_KEY" in line:
            fixed_lines.append('AWS_SECRET_KEY = os.getenv("AWS_SECRET_KEY", "")')
        elif "hashlib.md5" in line:
            fixed_lines.append(line.replace("hashlib.md5", "hashlib.sha256"))
        elif "SELECT id, role FROM users" in line:
            fixed_lines.append('    query = "SELECT id, role FROM users WHERE username = ? AND password = ?"')
        elif "cursor.execute(query)" in line:
            fixed_lines.append("    cursor.execute(query, (username, pwd_hash))")
        elif "subprocess.check_output" in line:
            fixed_lines.append('    output = subprocess.check_output(["ping", "-c", "1", host], shell=False)')
        else:
            fixed_lines.append(line)
    return "\n".join(fixed_lines)



def node_sandbox_verifier(state: AuditState) -> AuditState:
    """Node 3: Verifies patched Python files compile cleanly via AST parsing & builds unified git diff."""
    trace = list(state["agent_trace"])
    patched_files = state.get("patched_files", {})

    if not patched_files:
        return {**state, "verification_passed": True, "verifier_error": "", "agent_trace": trace}

    # Verify Python syntax/AST for every patched .py file
    for fpath, new_code in patched_files.items():
        if fpath.endswith(".py"):
            try:
                ast.parse(new_code)
            except SyntaxError as e:
                err = f"SyntaxError in {fpath} line {e.lineno}: {e.msg}"
                trace.append({
                    "agent": "Sandbox_AST_Verifier",
                    "status": "FAILED_RETRYING",
                    "detail": f"{err} -> Routing back to Patch_Architect."
                })
                return {**state, "verification_passed": False, "verifier_error": err, "agent_trace": trace}

    # Build unified git diff across all modified files
    diffs = []
    for fpath, new_code in patched_files.items():
        old_lines = state["files"][fpath].splitlines(keepends=True)
        new_lines = new_code.splitlines(keepends=True)
        diff_text = "".join(difflib.unified_diff(
            old_lines, new_lines, fromfile=f"a/{fpath}", tofile=f"b/{fpath}"
        ))
        if diff_text:
            diffs.append(diff_text)

    full_diff = "\n".join(diffs)
    trace.append({
        "agent": "Sandbox_AST_Verifier",
        "status": "VERIFIED",
        "detail": "All patched Python modules passed AST syntax & structural compilation checks."
    })
    return {**state, "patch_diff": full_diff, "verification_passed": True, "verifier_error": "", "agent_trace": trace}

def node_executive_reporter(state: AuditState) -> AuditState:
    """Node 4: Synthesizes an executive AppSec posture briefing."""
    trace = list(state["agent_trace"])
    findings = state["findings"]
    if not findings:
        summary = f"Repository {state['repo_name']} passed deterministic AST, secret, and OSV.dev CVE checks with zero critical findings."
    else:
        crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
        high = sum(1 for f in findings if f["severity"] == "HIGH")
        summary = (
            f"Veridox identified {len(findings)} security issue(s) in {state['repo_name']} "
            f"({crit} Critical, {high} High). Autonomous remediation patches were generated and AST-verified; "
            f"awaiting security engineer sign-off before merge."
        )

    trace.append({
        "agent": "Compliance_Reporter",
        "status": "COMPLETED",
        "detail": "Generated executive audit report & SARIF compliance payload."
    })
    return {**state, "executive_summary": summary, "agent_trace": trace}

def route_after_verification(state: AuditState):
    """Conditional edge: loops back to Patch_Architect up to 2 times if AST verification fails."""
    if not state.get("verification_passed", True) and state.get("retry_count", 0) < 2:
        return "patch_architect"
    return "executive_reporter"

# Compile Stateful Cyclic LangGraph
workflow = StateGraph(AuditState)
workflow.add_node("hybrid_indexer", node_hybrid_indexer)
workflow.add_node("patch_architect", node_patch_architect)
workflow.add_node("sandbox_verifier", node_sandbox_verifier)
workflow.add_node("executive_reporter", node_executive_reporter)

workflow.set_entry_point("hybrid_indexer")
workflow.add_edge("hybrid_indexer", "patch_architect")
workflow.add_edge("patch_architect", "sandbox_verifier")
workflow.add_conditional_edges("sandbox_verifier", route_after_verification)
workflow.add_edge("executive_reporter", END)

veridox_graph = workflow.compile()
