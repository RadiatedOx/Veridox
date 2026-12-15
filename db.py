import os
import json
import psycopg2
from psycopg2.extras import RealDictCursor
from pgvector.psycopg2 import register_vector
from dotenv import load_dotenv

load_dotenv()
DATABASE_URL = os.getenv("DATABASE_URL")

def get_conn():
    conn = psycopg2.connect(DATABASE_URL)
    register_vector(conn)
    return conn

def init_db():
    """Creates Veridox tables for repository scans, code embeddings, and HITL patch approvals."""
    conn = psycopg2.connect(DATABASE_URL)
    try:
        with conn.cursor() as cur:
            cur.execute("CREATE EXTENSION IF NOT EXISTS vector;")
        conn.commit()

        register_vector(conn)
        with conn.cursor() as cur:
            cur.execute("""
                CREATE TABLE IF NOT EXISTS veridox_scans (
                    id SERIAL PRIMARY KEY,
                    repo_name TEXT NOT NULL,
                    repo_url TEXT NOT NULL,
                    grade TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    cve_count INTEGER DEFAULT 0,
                    vuln_count INTEGER DEFAULT 0,
                    status TEXT DEFAULT 'AWAITING_APPROVAL',
                    findings_json JSONB NOT NULL,
                    patch_diff TEXT,
                    executive_summary TEXT,
                    agent_trace JSONB,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS veridox_code_chunks (
                    id SERIAL PRIMARY KEY,
                    scan_id INTEGER REFERENCES veridox_scans(id) ON DELETE CASCADE,
                    file_path TEXT NOT NULL,
                    content TEXT NOT NULL,
                    embedding vector(384)
                );
            """)
        conn.commit()
        print("Veridox database initialized successfully!")
    finally:
        conn.close()

def save_scan(repo_name, repo_url, grade, risk_score, cve_count, vuln_count, findings, patch_diff, executive_summary, agent_trace):
    conn = get_conn()
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            status = "AWAITING_APPROVAL" if (cve_count + vuln_count) > 0 else "PASSED"
            cur.execute("""
                INSERT INTO veridox_scans
                (repo_name, repo_url, grade, risk_score, cve_count, vuln_count, status, findings_json, patch_diff, executive_summary, agent_trace)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s::jsonb)
                RETURNING *;
            """, (
                repo_name, repo_url, grade, risk_score, cve_count, vuln_count, status,
                json.dumps(findings), patch_diff, executive_summary, json.dumps(agent_trace)
            ))
            row = dict(cur.fetchone())
        conn.commit()
        return row
    finally:
        conn.close()

def store_code_chunks(scan_id, chunks_with_embeddings):
    conn = get_conn()
    try:
        with conn.cursor() as cur:
            for item in chunks_with_embeddings:
                cur.execute("""
                    INSERT INTO veridox_code_chunks (scan_id, file_path, content, embedding)
                    VALUES (%s, %s, %s, %s::vector);
                """, (scan_id, item["file_path"], item["content"], item["embedding"]))
        conn.commit()
    finally:
        conn.close()

def get_all_scans():
    conn = get_conn()
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("""
                SELECT id, repo_name, repo_url, grade, risk_score, cve_count, vuln_count, status, created_at
                FROM veridox_scans
                ORDER BY created_at DESC;
            """)
            return [dict(r) for r in cur.fetchall()]
    finally:
        conn.close()

def get_scan_by_id(scan_id):
    conn = get_conn()
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SELECT * FROM veridox_scans WHERE id = %s;", (scan_id,))
            row = cur.fetchone()
            return dict(row) if row else None
    finally:
        conn.close()

def update_scan_status(scan_id, new_status):
    conn = get_conn()
    try:
        with conn.cursor() as cur:
            cur.execute("UPDATE veridox_scans SET status = %s WHERE id = %s;", (new_status, scan_id))
        conn.commit()
    finally:
        conn.close()

def get_dashboard_metrics():
    conn = get_conn()
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("""
                SELECT
                    COUNT(*)::int AS total_scans,
                    COALESCE(SUM(cve_count), 0)::int AS total_cves,
                    COALESCE(SUM(vuln_count), 0)::int AS total_vulns,
                    COUNT(*) FILTER (WHERE status = 'AWAITING_APPROVAL')::int AS pending_approvals,
                    COUNT(*) FILTER (WHERE status = 'APPROVED')::int AS patches_merged
                FROM veridox_scans;
            """)
            return dict(cur.fetchone())
    finally:
        conn.close()
