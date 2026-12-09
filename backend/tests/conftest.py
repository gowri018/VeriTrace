"""
Test bootstrap. Environment variables MUST be set before any `app.*` import,
because settings and the SQLAlchemy engine are created at import time.
The schema is created by running the real Alembic migrations (never create_all),
so the test-suite also exercises the migration itself.
"""
import os
import sys
import tempfile
import uuid
from pathlib import Path

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

_TMP = Path(tempfile.mkdtemp(prefix="veritrace-tests-"))
os.environ["ENVIRONMENT"] = "test"
os.environ["DATABASE_URL"] = f"sqlite:///{_TMP / 'test.db'}"
os.environ["JWT_SECRET"] = "test-only-secret-" + "x" * 40
os.environ["JWT_ALGORITHM"] = "HS256"
os.environ["ACCESS_TOKEN_EXPIRE_MINUTES"] = "30"
os.environ["UPLOAD_DIR"] = str(_TMP / "uploads")
os.environ["VECTOR_INDEX_DIR"] = str(_TMP / "vector_indexes")
os.environ["MAX_UPLOAD_SIZE_MB"] = "1"
os.environ["CORS_ORIGINS"] = "http://localhost:5173"

import pytest  # noqa: E402
from alembic import command  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

PASSWORD = "correct-horse-battery"

SAMPLE_CSV = (
    b"timestamp,host,user,event_type,process_name,parent_process,command_line,destination_ip\n"
    b"2026-01-01T10:00:00Z,HOST-A,alice,process_creation,powershell.exe,winword.exe,powershell -enc AAAA,203.0.113.7\n"
    b"2026-01-01T10:05:00,HOST-A,alice,login_success,,,,\n"
)


@pytest.fixture(scope="session", autouse=True)
def _migrated_database():
    from app.db_migrations import alembic_config

    command.upgrade(alembic_config(), "head")
    yield


@pytest.fixture()
def client():
    from app.main import app

    with TestClient(app) as c:  # context manager runs the lifespan (schema check)
        yield c


@pytest.fixture()
def make_user():
    from app.database import SessionLocal
    from app.services import user_service

    def _make(role: str = "analyst", password: str = PASSWORD, email: str | None = None, **kwargs):
        email = email or f"{role}-{uuid.uuid4().hex[:10]}@example.com"
        db = SessionLocal()
        try:
            user = user_service.create_user(db, email=email, full_name="Test User", password=password, role=role)
            for k, v in kwargs.items():
                setattr(user, k, v)
            if kwargs:
                db.commit()
            db.refresh(user)
            return user
        finally:
            db.close()

    return _make


@pytest.fixture()
def login(client):
    def _login(email: str, password: str = PASSWORD) -> dict:
        resp = client.post("/api/auth/login", json={"email": email, "password": password})
        assert resp.status_code == 200, resp.text
        return {"Authorization": f"Bearer {resp.json()['access_token']}"}

    return _login


# --------------------------------------------------------------------------- #
# Phase 2.1 embedding test support
# --------------------------------------------------------------------------- #
def pytest_configure(config):
    config.addinivalue_line(
        "markers",
        "real_model: needs the real default embedding model weights (opt-in: VERITRACE_TEST_REAL_MODEL=1)",
    )


TINY_EMBEDDING_DIM = 32


def _build_tiny_model(root, dimension: int, seed: int) -> str:
    """A tiny, randomly-initialised BERT sentence-transformers model built locally.

    TEST FIXTURE ONLY. It lets the suite run offline and fast while still going
    through the production load path (SentenceTransformer(<path>)). It makes no
    claim about embedding *quality*; real-model tests are marked `real_model`.
    Vocabulary = every printable ASCII char (plain and ##-continuation), so any
    ASCII text tokenizes to distinct ids instead of collapsing to [UNK].
    """
    import string

    import torch
    from sentence_transformers import SentenceTransformer

    try:  # sentence-transformers >= 6
        from sentence_transformers.sentence_transformer import modules as models
    except ImportError:  # older releases
        from sentence_transformers import models
    from transformers import BertConfig, BertModel, BertTokenizerFast

    hf_dir = root / "hf"
    hf_dir.mkdir(parents=True)
    chars = [c for c in string.printable if not c.isspace()]
    vocab = ["[PAD]", "[UNK]", "[CLS]", "[SEP]", "[MASK]"] + chars + ["##" + c for c in chars]
    (hf_dir / "vocab.txt").write_text("\n".join(vocab) + "\n", encoding="utf-8")
    try:  # transformers >= 5 takes the vocab directly and silently ignores vocab_file
        tokenizer = BertTokenizerFast(vocab={w: i for i, w in enumerate(vocab)}, do_lower_case=True)
    except TypeError:  # transformers 4.x
        tokenizer = BertTokenizerFast(vocab_file=str(hf_dir / "vocab.txt"), do_lower_case=True)
    # Guard: a tokenizer that fell back to [UNK] would make every embedding identical.
    assert tokenizer.tokenize("host: HOST-1")[:4] == ["h", "##o", "##s", "##t"], "tiny tokenizer did not load vocab"

    torch.manual_seed(seed)
    config = BertConfig(
        vocab_size=len(vocab), hidden_size=dimension, num_hidden_layers=1,
        num_attention_heads=2, intermediate_size=64, max_position_embeddings=512,
    )
    BertModel(config).save_pretrained(hf_dir)
    tokenizer.save_pretrained(hf_dir)

    st = SentenceTransformer(
        modules=[models.Transformer(str(hf_dir), max_seq_length=128), models.Pooling(dimension, pooling_mode="mean")]
    )
    out = root / "st"
    st.save(str(out))
    return str(out)


@pytest.fixture(scope="session")
def tiny_model_dir(tmp_path_factory) -> str:
    return _build_tiny_model(tmp_path_factory.mktemp("tiny-embedding-model"), TINY_EMBEDDING_DIM, seed=0)


@pytest.fixture(scope="session")
def tiny_model_dir_other_dim(tmp_path_factory) -> str:
    """A different model with a different embedding dimension (16)."""
    return _build_tiny_model(tmp_path_factory.mktemp("tiny-embedding-model-16"), 16, seed=1)


@pytest.fixture(scope="session")
def tiny_model_dir_copy(tiny_model_dir, tmp_path_factory) -> str:
    """Same weights/dimension as `tiny_model_dir` but a different model identifier (path)."""
    import shutil

    dest = tmp_path_factory.mktemp("tiny-embedding-model-copy") / "st"
    shutil.copytree(tiny_model_dir, dest)
    return str(dest)
