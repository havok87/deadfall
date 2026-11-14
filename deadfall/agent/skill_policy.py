"""Intent skill contracts and the gate before a worker's first model request."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from deadfall.agent.graph_nodes import hydrate
from deadfall.agent.run_context import activity
from deadfall.db.settings import get_setting

MODES = ("off", "shadow", "enforce")
SELECTION_FIELDS = {
    "required_skills": {
        "type": "array",
        "items": {"type": "string"},
        "description": "Exact worker-visible skill names required for this intent; [] only with no_skill_reason.",
    },
    "skill_rationale": {"type": "string", "description": "Why these skills apply to this specific intent."},
    "no_skill_reason": {
        "type": "string",
        "description": "Why no available skill applies; empty when skills are selected.",
    },
}


class SkillSelectionError(ValueError):
    pass


def selection(data: dict) -> dict:
    return {key: data.get(key, [] if key == "required_skills" else "") for key in SELECTION_FIELDS}


def validate_selection(data: dict, available: Any = None) -> dict:
    result = selection(data)
    names = result["required_skills"]
    if not isinstance(names, list) or any(not isinstance(n, str) or not n.strip() for n in names):
        raise SkillSelectionError("required_skills must be a list of exact skill names")
    if len(names) != len(set(names)):
        raise SkillSelectionError("required_skills must not contain duplicates")
    for key in ("skill_rationale", "no_skill_reason"):
        if not isinstance(result[key], str):
            raise SkillSelectionError(f"{key} must be text")
        result[key] = result[key].strip()
    if names:
        if not result["skill_rationale"]:
            raise SkillSelectionError("Explain the selected skills in skill_rationale")
        if result["no_skill_reason"]:
            raise SkillSelectionError("Use either required_skills or no_skill_reason, not both")
        if available is not None:
            missing = sorted(set(names) - set(available))
            if missing:
                raise SkillSelectionError("Skills unavailable to the worker: " + ", ".join(missing))
    elif not result["no_skill_reason"]:
        raise SkillSelectionError("Select required_skills or explain why none apply in no_skill_reason")
    return result


async def mode_for_task(task_id: int | None) -> str:
    default = await get_setting("skill_policy_mode", "shadow")
    mode = await get_setting(f"skill_policy.task.{task_id}", default) if task_id else default
    if mode not in MODES:
        raise SkillSelectionError(f"Invalid skill policy mode: {mode!r}")
    return mode


@dataclass
class SkillRuntime:
    task_id: int
    exploration_id: int
    catalog: Any

    async def prepare(self, intent: dict) -> str:
        mode = await mode_for_task(self.task_id)
        if mode == "off":
            return ""
        if mode == "enforce":
            self.catalog.reset_skill_session()
        data = hydrate(intent)
        report = {
            "mode": mode,
            **selection(data),
            "loaded": [],
            "status": "shadow",
            "error": "",
        }
        content = []
        try:
            chosen = validate_selection(data, self.catalog.skills)
            report.update(chosen)
            if mode == "enforce":
                for name in chosen["required_skills"]:
                    text, metadata = await self.catalog.load_skill(name, source="runtime")
                    content.append(f"## Required skill: {name}\n{text}")
                    report["loaded"].append(metadata)
                report["status"] = "loaded" if content else "waived"
            else:
                for name in chosen["required_skills"]:
                    self.catalog.check_skill(name)
        except (ValueError, OSError) as exc:
            report.update(status="blocked" if mode == "enforce" else "would_block", error=str(exc))
        await activity(
            "skill_policy",
            summary=f"Skill prerequisites: {report['status']}",
            detail=report["error"] or report["skill_rationale"] or report["no_skill_reason"],
            metadata=report,
            is_error=report["status"] == "blocked",
        )
        if report["status"] == "blocked":
            raise SkillSelectionError(report["error"])
        return "\n\n".join(content)
