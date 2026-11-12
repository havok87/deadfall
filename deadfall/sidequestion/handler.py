from __future__ import annotations

import json
import logging
import uuid
from typing import AsyncIterator

from deadfall.db.connection import pool
from deadfall.llmpool.pool import LLMPool

log = logging.getLogger("deadfall.sidequestion")


class SideQuestionHandler:
    def __init__(self, llm_pool: LLMPool) -> None:
        self._pool = llm_pool

    async def ask(
        self,
        session_key: str,
        question: str,
        client_id: str,
    ) -> AsyncIterator[str]:
        p = pool()
        session = await p.fetchrow("SELECT * FROM side_question_sessions WHERE session_key = $1", session_key)
        if not session:
            raise ValueError(f"session {session_key} not found")

        request_id = str(uuid.uuid4())
        generation = session["generation"]
        snapshot = session["snapshot"]

        await p.execute(
            "INSERT INTO side_question_requests "
            "(id, session_key, generation, client_id, question, status, model, snapshot_at) "
            "VALUES ($1, $2, $3, $4, $5, 'running', $6, now())",
            request_id,
            session_key,
            generation,
            client_id,
            question,
            json.dumps({"pool": "default"}),
        )

        context = snapshot if isinstance(snapshot, dict) else json.loads(snapshot)
        messages = [
            {"role": "system", "content": self._build_system(context)},
            {"role": "user", "content": question},
        ]

        answer_parts: list[str] = []
        try:
            async for chunk in self._pool.complete(messages=messages):
                if chunk.delta_text:
                    answer_parts.append(chunk.delta_text)
                    yield chunk.delta_text

            answer = "".join(answer_parts)
            await p.execute(
                "UPDATE side_question_requests SET status = 'completed', answer = $1 WHERE id = $2",
                answer,
                request_id,
            )
        except Exception as exc:
            await p.execute(
                "UPDATE side_question_requests SET status = 'failed', error = $1 WHERE id = $2",
                str(exc),
                request_id,
            )
            raise

    def _build_system(self, context: dict) -> str:
        parts = ["You are a security research assistant helping with a penetration test."]
        if context.get("goal"):
            parts.append(f"Current goal: {context['goal']}")
        if context.get("findings"):
            parts.append(f"Findings so far: {len(context['findings'])}")
        return "\n".join(parts)
