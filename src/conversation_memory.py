# -*- coding: utf-8 -*-
"""
Conversation memory for context-aware AI Chat, plus copilot audit logging.
"""

import json
from datetime import datetime
from pathlib import Path


class ConversationMemory:
    """
    Stores the last N conversation turns and makes them available as
    additional context when building RAG prompts, so follow-up questions
    work correctly ("and what about admin3?" after "who accessed salary?").
    Also maintains an in-session audit log of every copilot interaction.
    """

    def __init__(self, max_turns: int = 6):
        self.max_turns = max_turns          # pairs (user + assistant)
        self._turns: list[dict] = []
        self._audit: list[dict] = []

    # ── Turn management ────────────────────────────────────────────────────

    def add_user(self, content: str) -> None:
        self._turns.append({"role": "user", "content": content,
                             "ts": datetime.now().isoformat()})
        self._trim()

    def add_assistant(self, content: str) -> None:
        self._turns.append({"role": "assistant", "content": content,
                             "ts": datetime.now().isoformat()})
        self._trim()

    def _trim(self) -> None:
        # Keep at most max_turns * 2 messages (user + assistant pairs)
        if len(self._turns) > self.max_turns * 2:
            self._turns = self._turns[-(self.max_turns * 2):]

    def build_context_prefix(self) -> str:
        """
        Return a text block of recent conversation to prepend to the
        current RAG prompt so the LLM knows what was already discussed.
        """
        if not self._turns:
            return ""
        lines = ["--- Recent conversation context ---"]
        for t in self._turns[:-1]:          # exclude the current question
            role = "User" if t["role"] == "user" else "Assistant"
            snippet = t["content"][:250].replace("\n", " ")
            lines.append(f"{role}: {snippet}")
        lines.append("--- End context ---")
        return "\n".join(lines)

    def clear(self) -> None:
        self._turns = []

    def get_turns(self) -> list[dict]:
        return list(self._turns)

    # ── Audit log ──────────────────────────────────────────────────────────

    def log_query(self, question: str, intent: str,
                  context_used: int, answer: str,
                  analyst: str = "unknown") -> None:
        """Record every copilot interaction for compliance audit purposes."""
        self._audit.append({
            "timestamp":     datetime.now().isoformat(),
            "analyst":       analyst,
            "question":      question,
            "intent":        intent,
            "context_events":context_used,
            "answer_preview":answer[:300],
        })

    def get_audit_log(self) -> list[dict]:
        return list(self._audit)

    def export_audit_log(self, path: str | Path) -> None:
        Path(path).write_text(
            json.dumps(self._audit, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
