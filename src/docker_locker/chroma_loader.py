"""Chroma vector database loader and query interface for Contoso policy guidelines.

Loads rules/policy_pack.yml into a persistent Chroma collection using local
all-MiniLM-L6-v2 ONNX embeddings. Supports both semantic search with category
filters and deterministic exact rule_id lookup.
"""
from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any, Mapping, Optional

import chromadb
import yaml

DEFAULT_POLICY_PATH = Path("rules/policy_pack.yml")
DEFAULT_CHROMA_DIR = Path("data/chroma")
COLLECTION_NAME = "contoso_policies"


def load_policy_pack(path: str | Path = DEFAULT_POLICY_PATH) -> list[dict[str, Any]]:
    """Reads and parses the YAML policy pack."""
    policy_file = Path(path)
    if not policy_file.exists():
        raise FileNotFoundError(f"Policy pack not found at {policy_file}")
    with policy_file.open("r", encoding="utf-8") as f:
        data = yaml.safe_load(f)
    if not data or "policies" not in data:
        raise ValueError(f"Invalid policy pack at {policy_file}: missing 'policies' list")
    return data["policies"]


def get_chroma_client(persist_dir: str | Path = DEFAULT_CHROMA_DIR) -> chromadb.PersistentClient:
    """Returns a persistent Chroma client pointing to the given directory."""
    path_obj = Path(persist_dir)
    path_obj.mkdir(parents=True, exist_ok=True)
    return chromadb.PersistentClient(path=str(path_obj))


def populate_policy_collection(
    client: Optional[chromadb.PersistentClient] = None,
    policies: Optional[list[dict[str, Any]]] = None,
    collection_name: str = COLLECTION_NAME,
    persist_dir: str | Path = DEFAULT_CHROMA_DIR,
    recreate: bool = False,
) -> chromadb.Collection:
    """Populates or updates the Chroma collection from policy definitions."""
    if client is None:
        client = get_chroma_client(persist_dir)
    if policies is None:
        policies = load_policy_pack()

    if recreate:
        try:
            client.delete_collection(name=collection_name)
        except Exception:
            pass

    collection = client.get_or_create_collection(
        name=collection_name,
        metadata={"description": "Contoso Logistics Coding Policies"}
    )

    ids = []
    documents = []
    metadatas = []

    for rule in policies:
        rule_id = str(rule["rule_id"])
        category = str(rule.get("category", "")).upper()
        title = str(rule.get("title", ""))
        rule_text = str(rule.get("rule_text", ""))
        compliant = str(rule.get("compliant_example", ""))
        non_compliant = str(rule.get("non_compliant_example", ""))
        semgrep_id = str(rule.get("semgrep_rule_id", ""))

        doc_text = (
            f"Rule {rule_id}: {title} ({category})\n"
            f"Guideline: {rule_text}\n"
            f"Non-compliant example:\n{non_compliant}\n"
            f"Compliant example:\n{compliant}"
        )

        ids.append(rule_id)
        documents.append(doc_text)
        metadatas.append({
            "rule_id": rule_id,
            "category": category,
            "title": title,
            "rule_text": rule_text,
            "compliant_example": compliant,
            "non_compliant_example": non_compliant,
            "semgrep_rule_id": semgrep_id,
        })

    if ids:
        collection.upsert(ids=ids, documents=documents, metadatas=metadatas)

    return collection


def query_policies(
    collection: chromadb.Collection,
    query_text: Optional[str] = None,
    rule_id: Optional[str] = None,
    category: Optional[str] = None,
    n_results: int = 3,
) -> list[dict[str, Any]]:
    """Queries policies by exact rule_id or semantic search with category filter.

    Returns a list of dicts with rule_id, category, title, rule_text, etc.
    """
    # 1. Exact lookup if rule_id provided
    if rule_id:
        # Check direct id match or prefix/variant match (e.g., SEC-001 vs SEC-001-HARDCODED-CREDS)
        res = collection.get(ids=[rule_id])
        if not res["ids"] and "-" in rule_id:
            # Try leading part e.g. SEC-001 from SEC-001-HARDCODED-CREDS
            short_id = rule_id.split("-")[0] + "-" + rule_id.split("-")[1]
            res = collection.get(ids=[short_id])

        if res["ids"]:
            meta = res["metadatas"][0] if res["metadatas"] else {}
            return [{
                "rule_id": res["ids"][0],
                "category": meta.get("category", ""),
                "title": meta.get("title", ""),
                "rule_text": meta.get("rule_text", ""),
                "compliant_example": meta.get("compliant_example", ""),
                "non_compliant_example": meta.get("non_compliant_example", ""),
                "semgrep_rule_id": meta.get("semgrep_rule_id", ""),
                "distance": 0.0,
            }]

    # 2. Semantic query
    if not query_text:
        return []

    where_filter = None
    if category:
        where_filter = {"category": category.upper()}

    kwargs: dict[str, Any] = {
        "query_texts": [query_text],
        "n_results": min(n_results, collection.count() or 1),
    }
    if where_filter:
        kwargs["where"] = where_filter

    raw = collection.query(**kwargs)
    results: list[dict[str, Any]] = []

    if raw and raw.get("ids") and raw["ids"][0]:
        for i, rid in enumerate(raw["ids"][0]):
            meta = raw["metadatas"][0][i] if raw.get("metadatas") else {}
            dist = raw["distances"][0][i] if raw.get("distances") else 0.0
            results.append({
                "rule_id": rid,
                "category": meta.get("category", ""),
                "title": meta.get("title", ""),
                "rule_text": meta.get("rule_text", ""),
                "compliant_example": meta.get("compliant_example", ""),
                "non_compliant_example": meta.get("non_compliant_example", ""),
                "semgrep_rule_id": meta.get("semgrep_rule_id", ""),
                "distance": dist,
            })

    return results


def build_rule_text_lookup(collection: chromadb.Collection) -> dict[str, str]:
    """Returns a mapping of rule_id -> rule_text for all policies.
    Used by validation.py's check_citation(ticket, retrieved_rules)."""
    count = collection.count()
    if count == 0:
        return {}
    all_docs = collection.get()
    lookup = {}
    for rid, meta in zip(all_docs["ids"], all_docs["metadatas"]):
        lookup[rid] = meta.get("rule_text", "")
        # Also map semgrep_rule_id alias if present
        semgrep_id = meta.get("semgrep_rule_id")
        if semgrep_id:
            lookup[semgrep_id] = meta.get("rule_text", "")
    return lookup


def main() -> None:
    parser = argparse.ArgumentParser(description="Load Contoso policies into Chroma vector store")
    parser.add_argument("--policy-file", default=str(DEFAULT_POLICY_PATH), help="Path to policy YAML")
    parser.add_argument("--chroma-dir", default=str(DEFAULT_CHROMA_DIR), help="Persistent Chroma directory")
    parser.add_argument("--recreate", action="store_true", help="Delete and recreate collection")
    args = parser.parse_args()

    print(f"Loading policies from {args.policy_file}...")
    policies = load_policy_pack(args.policy_file)
    print(f"Parsed {len(policies)} policies.")

    print(f"Populating Chroma collection '{COLLECTION_NAME}' at {args.chroma_dir}...")
    client = get_chroma_client(args.chroma_dir)
    col = populate_policy_collection(client, policies, recreate=args.recreate)
    print(f"Successfully loaded {col.count()} policies into Chroma.")


if __name__ == "__main__":
    main()
