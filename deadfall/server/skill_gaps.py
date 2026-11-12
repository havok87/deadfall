from deadfall.config.config import skill_dir
from deadfall.db.connection import pool
from deadfall.skills.loader import load_skills


async def check_skill_gap(skill_name, agent_key, task_id):
    found = skill_name in load_skills(str(skill_dir()))
    await pool().execute(
        "INSERT INTO skill_usage(skill,agent_key,task_id,found) VALUES($1,$2,$3,$4)",
        skill_name,
        agent_key,
        task_id,
        found,
    )
    return found


async def list_gaps(limit=50):
    return [
        dict(r)
        for r in await pool().fetch("SELECT * FROM skill_usage WHERE NOT found ORDER BY ts DESC LIMIT $1", limit)
    ]
