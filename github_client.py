import re
import httpx

async def fetch_github_repo(repo_url: str, max_files: int = 12):
    """Fetches Python files and requirements.txt from any public GitHub repository URL."""
    match = re.search(r"github\.com/([^/]+)/([^/]+)", repo_url.strip())
    if not match:
        raise ValueError("Invalid GitHub URL. Expected format: https://github.com")

    owner = match.group(1)
    repo = match.group(2).replace(".git", "").split("/")[0]
    repo_name = f"{owner}/{repo}"

    async with httpx.AsyncClient(timeout=15.0) as client:
        meta_res = await client.get(f"https://github.com{owner}/{repo}")
        if meta_res.status_code != 200:
            raise ValueError(f"Repository '{repo_name}' not found or is private (HTTP {meta_res.status_code}).")
        default_branch = meta_res.json().get("default_branch", "main")

        tree_res = await client.get(
            f"https://github.com{owner}/{repo}/git/trees/{default_branch}?recursive=1"
        )
        if tree_res.status_code != 200:
            raise ValueError("Unable to read repository file tree.")

        tree = tree_res.json().get("tree", [])
        target_files = [
            item["path"] for item in tree
            if item["type"] == "blob" and (
                item["path"].endswith(".py") or item["path"].endswith("requirements.txt")
            )
        ][:max_files]

        files_content = {}
        for path in target_files:
            raw_url = f"https://githubusercontent.com{owner}/{repo}/{default_branch}/{path}"
            f_res = await client.get(raw_url)
            if f_res.status_code == 200:
                files_content[path] = f_res.text[:12000]

        return {"repo_name": repo_name, "repo_url": f"https://github.com{repo_name}", "files": files_content}

def get_simulated_vulnerable_repo():
    """Realistic vulnerable payment microservice preset for instant 1-click live demos."""
    return {
        "repo_name": "acme-fintech/payment-gateway-api",
        "repo_url": "https://github.com",
        "files": {
            "requirements.txt": "fastapi==0.68.0\npyjwt==2.1.0\nrequests==2.25.0\npsycopg2-binary==2.9.9\n",
            "app/auth.py": (
                "import sqlite3\n"
                "import hashlib\n\n"
                "AWS_SECRET_KEY = \"AKIAIOSFODNN7EXAMPLEKEY99\"\n\n"
                "def authenticate_user(username: str, password: str):\n"
                "    conn = sqlite3.connect('payments.db')\n"
                "    cursor = conn.cursor()\n"
                "    # Vulnerable to SQL Injection & weak MD5 hashing\n"
                "    pwd_hash = hashlib.md5(password.encode()).hexdigest()\n"
                "    query = f\"SELECT id, role FROM users WHERE username = '{username}' AND password = '{pwd_hash}'\"\n"
                "    cursor.execute(query)\n"
                "    return cursor.fetchone()\n"
            ),
            "app/webhook.py": (
                "import subprocess\n\n"
                "def run_diagnostic_ping(host: str):\n"
                "    # Vulnerable to OS Command Injection\n"
                "    output = subprocess.check_output(f\"ping -c 1 {host}\", shell=True)\n"
                "    return output.decode()\n"
            )
        }
    }
