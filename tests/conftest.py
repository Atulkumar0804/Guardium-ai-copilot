"""
conftest.py — pytest shared fixtures and configuration.
Sets LLM_PROVIDER=mock and a temp ChromaDB path so tests run without
any external services (Ollama, OpenAI, PostgreSQL).
"""

import os
import tempfile
import pytest

# Set before any src imports resolve settings
os.environ["LLM_PROVIDER"]      = "mock"
os.environ["CHROMA_PERSIST_DIR"] = tempfile.mkdtemp(prefix="guardium_test_chroma_")
os.environ["DB_HOST"]            = "localhost"   # postgres not actually called in unit tests


@pytest.fixture(autouse=True)
def reset_vector_store():
    """Reset ChromaDB singleton between tests to avoid state leakage."""
    import src.vector_store as vs
    vs._chroma_client = None
    yield
    vs._chroma_client = None
