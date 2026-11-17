"""One interpretation of default versus explicitly configured visibility."""


def visible_skills(skills, names, configured=False):
    if not configured and not names:
        return dict(skills)
    allowed = set(names)
    return {
        name: skill for name, skill in skills.items()
        if name in allowed or skill.path.parent.name in allowed
    }
