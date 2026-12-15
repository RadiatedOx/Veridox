import ast
import re
import httpx

SECRET_PATTERNS = [
    ("Hardcoded AWS Access Key", r"AKIA[0-9A-Z]{16}", "CWE-798", "CRITICAL"),
    ("Hardcoded Private Key / Secret Token", r"(?i)(secret_key|api_key|password|token)\s*=\s*['\"][A-Za-z0-9_\-]{12,}['\"]", "CWE-798", "HIGH"),
]

async def scan_dependencies_osv(requirements_text: str):
    """Queries Google's live OSV.dev vulnerability database for real CVEs in requirements.txt."""
    if not requirements_text:
        return []

    packages = []
    for line in requirements_text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        match = re.match(r"^([a-zA-Z0-9_\-]+)==([0-9a-zA-Z\.\-]+)", line)
        if match:
            packages.append({"name": match.group(1), "version": match.group(2)})

    if not packages:
        return []

    queries = [{"version": p["version"], "package": {"name": p["name"], "ecosystem": "PyPI"}} for p in packages]
    cves = []

    try:
        async with httpx.AsyncClient(timeout=12.0) as client:
            res = await client.post("https://osv.dev", json={"queries": queries})
            if res.status_code == 200:
                results = res.json().get("results", [])
                for pkg, result in zip(packages, results):
                    vulns = result.get("vulns", [])
                    if vulns:
                        top_vuln = vulns[0]
                        cves.append({
                            "type": "CVE_DEPENDENCY",
                            "severity": "HIGH",
                            "cwe": top_vuln.get("id", "CVE-UNKNOWN"),
                            "file": "requirements.txt",
                            "line": 1,
                            "title": f"Vulnerable Package: {pkg['name']}=={pkg['version']} ({top_vuln.get('id')})",
                            "description": f"{len(vulns)} known security advisory(s) found in OSV.dev. Upgrade {pkg['name']} to latest patched release."
                        })
    except Exception as e:
        print(f"[OSV Scanner Warning] {e}")

    return cves

class PythonASTSecurityVisitor(ast.NodeVisitor):
    """Walks Python Abstract Syntax Trees (AST) to detect security flaws deterministically."""
    def __init__(self, file_path: str):
        self.file_path = file_path
        self.issues = []

    def visit_Call(self, node: ast.Call):
        func_name = ""
        if isinstance(node.func, ast.Name):
            func_name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            func_name = node.func.attr

        # 1. Dangerous eval() / exec()
        if func_name in ("eval", "exec"):
            self.issues.append({
                "type": "CODE_VULNERABILITY",
                "severity": "CRITICAL",
                "cwe": "CWE-95",
                "file": self.file_path,
                "line": node.lineno,
                "title": f"Arbitrary Code Execution via {func_name}()",
                "description": f"Dynamic execution using {func_name}() allows attackers to run arbitrary Python code."
            })

        # 2. OS Command Injection (subprocess with shell=True)
        if func_name in ("Popen", "call", "run", "check_output", "system"):
            has_shell_true = any(
                kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in node.keywords
            )
            if has_shell_true or func_name == "system":
                self.issues.append({
                    "type": "CODE_VULNERABILITY",
                    "severity": "CRITICAL",
                    "cwe": "CWE-78",
                    "file": self.file_path,
                    "line": node.lineno,
                    "title": "OS Command Injection (shell=True)",
                    "description": "Executing shell commands with unsanitized string formatting enables remote command execution."
                })

        # 3. SQL Injection via f-string inside cursor.execute()
        if func_name == "execute" and node.args:
            arg0 = node.args[0]
            if isinstance(arg0, ast.JoinedStr):
                self.issues.append({
                    "type": "CODE_VULNERABILITY",
                    "severity": "CRITICAL",
                    "cwe": "CWE-89",
                    "file": self.file_path,
                    "line": node.lineno,
                    "title": "SQL Injection via Unparameterized f-string",
                    "description": "SQL query built using Python f-string interpolation instead of parameterized placeholders."
                })

        # 4. Weak cryptographic hashes (MD5 / SHA1)
        if func_name in ("md5", "sha1"):
            self.issues.append({
                "type": "CODE_VULNERABILITY",
                "severity": "MEDIUM",
                "cwe": "CWE-328",
                "file": self.file_path,
                "line": node.lineno,
                "title": f"Weak Cryptographic Hash ({func_name.upper()})",
                "description": f"{func_name.upper()} is collision-prone and unsafe for password or token hashing. Use bcrypt/Argon2 or SHA-256."
            })

        self.generic_visit(node)

def scan_python_files_ast(files_dict: dict):
    """Runs AST security analysis and regex secret detection across all Python files."""
    findings = []
    for path, code in files_dict.items():
        if not path.endswith(".py"):
            continue

        # Regex secret scanning line-by-line
        for idx, line in enumerate(code.splitlines(), start=1):
            for label, pattern, cwe, sev in SECRET_PATTERNS:
                if re.search(pattern, line):
                    findings.append({
                        "type": "SECRET_LEAK",
                        "severity": sev,
                        "cwe": cwe,
                        "file": path,
                        "line": idx,
                        "title": label,
                        "description": f"Sensitive credential detected in source code on line {idx}. Move to environment variables."
                    })

        # AST structural scanning
        try:
            tree = ast.parse(code)
            visitor = PythonASTSecurityVisitor(path)
            visitor.visit(tree)
            findings.extend(visitor.issues)
        except SyntaxError:
            pass

    return findings
