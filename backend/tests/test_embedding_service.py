"""Phase 2.1 - embedding service tests.

Most tests load a tiny locally-built sentence-transformers model (conftest
`tiny_model_dir`) through the real production load path, so they are offline and
fast. Tests marked `real_model` use the configured default model
(BAAI/bge-small-en-v1.5) and only run with VERITRACE_TEST_REAL_MODEL=1.
"""
import os

import pytest

from app.core.config import DEFAULT_EMBEDDING_MODEL, ConfigurationError, Settings
from app.services.embedding_service import (
    EmbeddingInputError,
    EmbeddingModelLoadError,
    EmbeddingService,
)
from tests.conftest import TINY_EMBEDDING_DIM


@pytest.fixture(scope="module")
def service(tiny_model_dir):
    svc = EmbeddingService(model_name=tiny_model_dir, device="cpu", batch_size=2)
    svc.load()
    return svc


# 1. service loads ---------------------------------------------------------- #
def test_service_loads_and_exposes_metadata(service, tiny_model_dir):
    assert service.is_loaded
    info = service.info
    assert info.model_name == tiny_model_dir
    assert info.model_id == tiny_model_dir
    assert info.dimension == TINY_EMBEDDING_DIM
    assert info.device == "cpu"
    assert info.batch_size == 2
    assert info.normalized is True
    assert info.library.startswith("sentence-transformers ")


def test_load_is_idempotent(service):
    assert service.load() is service.load()


# 2. invalid configuration fails clearly ------------------------------------ #
def test_missing_model_fails_clearly(tmp_path):
    bad = str(tmp_path / "does-not-exist")
    with pytest.raises(EmbeddingModelLoadError) as exc:
        EmbeddingService(model_name=bad, device="cpu").load()
    assert bad in str(exc.value)
    assert "EMBEDDING_MODEL_NAME" in str(exc.value)


def test_invalid_device_fails_clearly(tiny_model_dir):
    with pytest.raises(EmbeddingModelLoadError) as exc:
        EmbeddingService(model_name=tiny_model_dir, device="not-a-device").load()
    assert "not-a-device" in str(exc.value)


def test_empty_model_name_and_bad_batch_size_rejected(tiny_model_dir):
    with pytest.raises(EmbeddingModelLoadError):
        EmbeddingService(model_name="   ", device="cpu")
    with pytest.raises(EmbeddingModelLoadError):
        EmbeddingService(model_name=tiny_model_dir, device="cpu", batch_size=0)


def test_settings_validate_embedding_config():
    s = Settings(_env_file=None, environment="development")
    assert s.embedding_model_name == DEFAULT_EMBEDDING_MODEL == "BAAI/bge-small-en-v1.5"
    assert s.embedding_device == "cpu" and s.embedding_batch_size == 32
    with pytest.raises(ConfigurationError):
        Settings(_env_file=None, environment="development", embedding_model_name="  ")
    with pytest.raises(ConfigurationError):
        Settings(_env_file=None, environment="development", embedding_device="tpu")
    with pytest.raises(ValueError):
        Settings(_env_file=None, environment="development", embedding_batch_size=0)


def test_service_reads_model_config_from_settings(tiny_model_dir):
    s = Settings(
        _env_file=None, environment="development",
        embedding_model_name=tiny_model_dir, embedding_device="CPU", embedding_batch_size=7,
    )
    svc = EmbeddingService(settings=s)
    assert svc.info.model_name == tiny_model_dir
    assert svc.info.batch_size == 7 and svc.info.device == "cpu"


# 3. one text --------------------------------------------------------------- #
def test_single_text_produces_embedding(service):
    vec = service.embed_text("host: HOST-A\nuser: alice")
    assert isinstance(vec, list) and len(vec) == TINY_EMBEDDING_DIM
    assert all(isinstance(x, float) for x in vec)
    assert abs(sum(x * x for x in vec) ** 0.5 - 1.0) < 1e-4  # L2-normalised


# 4. batch ------------------------------------------------------------------ #
def test_batch_embedding_preserves_order_and_spans_multiple_batches(service):
    texts = [f"host: HOST-{i}" for i in range(5)]  # batch_size=2 -> 3 internal batches
    vectors = service.embed_texts(texts)
    assert len(vectors) == 5
    assert len({tuple(v) for v in vectors}) == 5  # distinct inputs -> distinct vectors
    for text, vec in zip(texts, vectors):
        single = service.embed_text(text)
        assert max(abs(a - b) for a, b in zip(single, vec)) < 1e-4  # same up to padding noise


def test_empty_batch_returns_empty_list(service):
    assert service.embed_texts([]) == []


# 5/6. dimension consistency ------------------------------------------------ #
def test_dimension_is_consistent_across_inputs_and_calls(service):
    short, long = "a", "command_line: " + "powershell -enc AAAA " * 40
    dims = {len(service.embed_text(short)), len(service.embed_text(long))}
    dims |= {len(v) for v in service.embed_texts([short, long, short])}
    dims |= {len(service.embed_text(short)) for _ in range(3)}
    assert dims == {service.dimension} == {TINY_EMBEDDING_DIM}


def test_same_input_gives_same_output(service):
    a = service.embed_text("user: alice")
    b = service.embed_text("user: alice")
    assert len(a) == len(b) == service.dimension
    assert max(abs(x - y) for x, y in zip(a, b)) < 1e-6


@pytest.mark.parametrize("bad", ["", "   ", None, 5])
def test_unusable_input_is_rejected_clearly(service, bad):
    with pytest.raises(EmbeddingInputError):
        service.embed_texts(["ok text", bad])


def test_single_string_instead_of_sequence_rejected(service):
    with pytest.raises(EmbeddingInputError):
        service.embed_texts("not a list")


# Real default model (opt-in) ----------------------------------------------- #
@pytest.mark.real_model
@pytest.mark.skipif(
    os.environ.get("VERITRACE_TEST_REAL_MODEL") != "1",
    reason="opt-in: set VERITRACE_TEST_REAL_MODEL=1 (needs network or a cached BAAI/bge-small-en-v1.5)",
)
def test_real_default_model_loads_and_embeds():
    svc = EmbeddingService()  # settings default
    info = svc.load()
    assert info.model_name == DEFAULT_EMBEDDING_MODEL
    assert info.dimension == 384
    vectors = svc.embed_texts(["event_type: process_creation", "event_type: login_success"])
    assert len(vectors) == 2 and all(len(v) == 384 for v in vectors)
