"""Versioned instructions appended without replacing operator-authored prompts."""

MARKER = "## Intent skill contract (v1)"
PLANNER = f"""{MARKER}
Every intent, including items in add_intent batches and JSON responses, must include:
- required_skills: exact names from the worker-visible skill catalog.
- skill_rationale: why those skills apply to this intent.
- no_skill_reason: empty when skills are selected; otherwise explain why no available skill applies.
Select all skills needed for the intent, not every skill in the catalog. A small tool-call budget
does not waive skill prerequisites. Never invent a skill name or treat listing a skill as loading it.
Use set_intent_skills to repair an existing intent with missing or unavailable prerequisites.
In enforcement mode the runtime blocks workers until their selections are valid and required
skill contents are loaded. Inspect blocked reasons and repair the selection before redispatch.
"""
WORKER = f"""{MARKER}
Your intent records required_skills and the reason for selecting them, or an explicit no_skill_reason.
In enforcement mode the runtime loads required skill contents before your first turn; follow the
included instructions. In observation/off mode, load the applicable selected skills yourself before
substantive work. A tool-count or speed limit never means skipping required skill instructions.
Load additional relevant skills if evidence expands the intent. Unavailable prerequisites must be
reported as a block, not silently replaced with shell commands. A load is evidence that instructions
were delivered, not proof that the skill was followed or that the intent succeeded.
"""


def append_contract(template: str, role: str) -> str:
    if role not in ("planner", "worker") or MARKER in template:
        return template
    return template.rstrip() + "\n\n" + (PLANNER if role == "planner" else WORKER)


def planner_catalog(skills: dict) -> str:
    catalog = "\n".join(f"- {name}: {skill.description}" for name, skill in sorted(skills.items()))
    return PLANNER + "\nWorker-visible skill catalog:\n" + (catalog or "(No skills are visible to this worker.)")
