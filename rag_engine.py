import numpy as np
from rank_bm25 import BM25Okapi
from sentence_transformers import SentenceTransformer

print("Loading Veridox CPU code embedding model...")
embedder = SentenceTransformer("all-MiniLM-L6-v2")

def chunk_codebase(files_dict: dict, chunk_lines: int = 35):
    """Splits repository files into overlapping code chunks with dense embeddings."""
    chunks = []
    for file_path, content in files_dict.items():
        lines = content.splitlines()
        if not lines:
            continue
        for start in range(0, len(lines), chunk_lines):
            snippet = "\n".join(lines[start : start + chunk_lines])
            chunks.append({
                "file_path": file_path,
                "start_line": start + 1,
                "content": snippet
            })

    if not chunks:
        return []

    texts = [f"File: {c['file_path']}\n{c['content']}" for c in chunks]
    vectors = embedder.encode(texts)
    for c, vec in zip(chunks, vectors):
        c["embedding"] = vec.tolist()

    return chunks

def hybrid_retrieve_context(query: str, chunks: list, top_k: int = 3):
    """Combines BM25 lexical matching + dense cosine similarity for hybrid code retrieval."""
    if not chunks:
        return ""

    # 1. Dense Semantic Score
    q_vec = embedder.encode(query)
    doc_vecs = np.array([c["embedding"] for c in chunks])
    dense_scores = np.dot(doc_vecs, q_vec) / (
        np.linalg.norm(doc_vecs, axis=1) * np.linalg.norm(q_vec) + 1e-9
    )

    # 2. Sparse BM25 Lexical Score
    tokenized_corpus = [c["content"].lower().split() for c in chunks]
    bm25 = BM25Okapi(tokenized_corpus)
    bm25_scores = np.array(bm25.get_scores(query.lower().split()))
    if bm25_scores.max() > 0:
        bm25_scores = bm25_scores / bm25_scores.max()

    # 3. Reciprocal Weighted Fusion (60% Dense + 40% BM25)
    hybrid_scores = 0.6 * dense_scores + 0.4 * bm25_scores
    top_idx = np.argsort(hybrid_scores)[-top_k:][::-1]

    context_blocks = []
    for idx in top_idx:
        c = chunks[idx]
        context_blocks.append(f"--- {c['file_path']} (Line {c['start_line']}) ---\n{c['content']}")

    return "\n\n".join(context_blocks)
