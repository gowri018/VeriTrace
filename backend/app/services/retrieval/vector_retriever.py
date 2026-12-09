"""
Vector retrieval entry point.

Semantic search (Phase 2.3) is implemented in ``semantic_retriever.SemanticRetriever``; this module
keeps the historical ``VectorRetriever`` name importable. Graph retrieval and hybrid GraphRAG
retrieval (Phase 2.4) live in ``graph_retriever`` / ``hybrid_retriever``.
"""
from app.services.retrieval.semantic_retriever import SemanticRetriever

VectorRetriever = SemanticRetriever

__all__ = ["VectorRetriever", "SemanticRetriever"]
