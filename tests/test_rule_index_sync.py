"""YAML is the source of truth; Chroma is rebuilt from it whenever they disagree.
Uses a stand-in embedding function so the test needs no model download."""
import hashlib
from pathlib import Path

import numpy as np
import pytest
import yaml
from chromadb.api.types import EmbeddingFunction

from docker_locker.chroma_loader import (
    COLLECTION_NAME,
    check_unique_rule_ids,
    get_chroma_client,
    policy_pack_fingerprint,
    sync_policy_collection,
)


class HashEmbedding(EmbeddingFunction):
    """Deterministic 16-dim vectors from a hash. Not semantic; only for plumbing tests."""

    def __init__(self):
        pass

    def __call__(self, input):
        return [np.frombuffer(hashlib.sha256(t.encode()).digest()[:16], dtype=np.uint8).astype(np.float32)
                for t in input]

    @staticmethod
    def name():
        return "test-hash"

    def get_config(self):
        return {}

    @staticmethod
    def build_from_config(config):
        return HashEmbedding()


def rule(rid, cat="SECURITY", text="Never do the bad thing."):
    return {"rule_id": rid, "category": cat, "title": rid, "rule_text": text,
            "compliant_example": "ok();", "non_compliant_example": "bad();", "semgrep_rule_id": f"{rid}-X"}


def write_pack(path, rules):
    path.write_text(yaml.safe_dump({"version": "1.0", "policies": rules}, sort_keys=False), encoding="utf-8")


def ids_in(chroma_dir):
    return set(get_chroma_client(chroma_dir).get_collection(COLLECTION_NAME).get(include=[])["ids"])


EF = HashEmbedding()


def test_first_sync_builds_then_second_is_a_no_op(tmp_path):
    pack, db = tmp_path / "pack.yml", tmp_path / "chroma"
    write_pack(pack, [rule("SEC-001"), rule("SEC-002")])
    assert sync_policy_collection(pack, db, embedding_function=EF)["status"] == "rebuilt"
    again = sync_policy_collection(pack, db, embedding_function=EF)
    assert again["status"] == "in_sync" and again["rules"] == 2


def test_rule_added_to_yaml_appears_in_chroma(tmp_path):
    pack, db = tmp_path / "pack.yml", tmp_path / "chroma"
    write_pack(pack, [rule("SEC-001")])
    sync_policy_collection(pack, db, embedding_function=EF)
    write_pack(pack, [rule("SEC-001"), rule("SEC-021")])
    out = sync_policy_collection(pack, db, embedding_function=EF)
    assert out["status"] == "rebuilt" and ids_in(db) == {"SEC-001", "SEC-021"}


def test_rule_only_in_chroma_is_removed(tmp_path):
    """The SEC-021 situation: Chroma has a rule the YAML does not."""
    pack, db = tmp_path / "pack.yml", tmp_path / "chroma"
    write_pack(pack, [rule("SEC-001"), rule("SEC-021")])
    sync_policy_collection(pack, db, embedding_function=EF)
    write_pack(pack, [rule("SEC-001")])
    sync_policy_collection(pack, db, embedding_function=EF)
    assert ids_in(db) == {"SEC-001"}


def test_edited_rule_text_triggers_rebuild(tmp_path):
    pack, db = tmp_path / "pack.yml", tmp_path / "chroma"
    write_pack(pack, [rule("SEC-001", text="Old wording.")])
    sync_policy_collection(pack, db, embedding_function=EF)
    write_pack(pack, [rule("SEC-001", text="New wording.")])
    assert sync_policy_collection(pack, db, embedding_function=EF)["status"] == "rebuilt"
    meta = get_chroma_client(db).get_collection(COLLECTION_NAME).get(ids=["SEC-001"])["metadatas"][0]
    assert meta["rule_text"] == "New wording."


def test_stray_collections_are_removed(tmp_path):
    pack, db = tmp_path / "pack.yml", tmp_path / "chroma"
    write_pack(pack, [rule("SEC-001")])
    get_chroma_client(db).create_collection("policies", embedding_function=EF)
    out = sync_policy_collection(pack, db, embedding_function=EF)
    assert out["pruned"] == ["policies"]
    assert [c if isinstance(c, str) else c.name for c in get_chroma_client(db).list_collections()] == [COLLECTION_NAME]


def test_duplicate_rule_ids_in_yaml_are_refused(tmp_path):
    with pytest.raises(ValueError, match="SEC-001"):
        check_unique_rule_ids([rule("SEC-001"), rule("SEC-001")])


def test_fingerprint_ignores_line_endings(tmp_path):
    a, b = tmp_path / "a.yml", tmp_path / "b.yml"
    a.write_bytes(b"policies:\n  - x\n")
    b.write_bytes(b"policies:\r\n  - x\r\n")
    assert policy_pack_fingerprint(a) == policy_pack_fingerprint(b)
