from __future__ import annotations

import logging

from deadfall.db.connection import pool

log = logging.getLogger("deadfall.agent.promptcatalog")


class PromptCatalog:
    def __init__(self) -> None:
        self._cache: dict[tuple[int, int], str] = {}

    async def get(self, agent_id: int, version: int | None = None) -> str:
        if version is not None:
            key = (agent_id, version)
            if key in self._cache:
                return self._cache[key]
            row = await pool().fetchrow(
                "SELECT template_text, version FROM agent_prompts WHERE agent_id = $1 AND version = $2",
                agent_id,
                version,
            )
        else:
            row = await pool().fetchrow(
                "SELECT template_text, version FROM agent_prompts WHERE agent_id = $1 ORDER BY version DESC LIMIT 1",
                agent_id,
            )

        if row is None:
            raise KeyError(f"no prompt for agent_id={agent_id}, version={version}")

        body = row["template_text"]
        v = version if version is not None else row["version"]
        self._cache[(agent_id, v)] = body
        return body

    def invalidate(self, agent_id: int | None = None) -> None:
        if agent_id is None:
            self._cache.clear()
            return
        self._cache = {k: v for k, v in self._cache.items() if k[0] != agent_id}
