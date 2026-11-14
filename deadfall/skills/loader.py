from __future__ import annotations

import logging
import re
import yaml
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

log = logging.getLogger("deadfall.skills")


@dataclass
class Skill:
    name: str
    path: Path
    description: str = ""
    content: str = ""
    frontmatter: dict[str, Any] = field(default_factory=dict)

    @property
    def mcp_names(self) -> list[str]:
        """A single YAML server name and a list declare the same dependency."""
        names = self.frontmatter.get("mcps") or []
        return [names] if isinstance(names, str) else names


def load_skills(skill_dir: str | Path) -> dict[str, Skill]:
    d = Path(skill_dir)
    if not d.is_dir():
        log.warning("skill directory does not exist: %s", d)
        return {}

    skills: dict[str, Skill] = {}
    paths = list(d.glob("*/SKILL.md")) + list(d.glob("*.md"))
    for md in paths:
        try:
            text = md.read_text(encoding="utf-8")
            fm, body = _parse_frontmatter(text)
            name = md.parent.name if md.name == "SKILL.md" else fm.get("name", md.stem)
            skills[name] = Skill(
                name=name,
                path=md,
                description=fm.get("description", ""),
                content=body.strip(),
                frontmatter=fm,
            )
        except Exception:
            log.debug("failed to load skill %s", md, exc_info=True)

    log.info("loaded %d skills from %s", len(skills), d)
    return skills


_FM_RE = re.compile(r"^---\s*\n(.*?)\n---\s*\n", re.DOTALL)


def _parse_frontmatter(text: str) -> tuple[dict[str, Any], str]:
    m = _FM_RE.match(text)
    if not m:
        return {}, text
    fm_text = m.group(1)
    body = text[m.end() :]
    try:
        fm = yaml.safe_load(fm_text) or {}
    except yaml.YAMLError:
        fm = {}
    return fm if isinstance(fm, dict) else {}, body
