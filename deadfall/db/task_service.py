from __future__ import annotations

import json

from deadfall.db.connection import pool


async def create_task(data: dict) -> dict:
    from deadfall.db.task_validation import source_ids, company_ids

    description = data.get("description") or data.get("name") or "Unnamed task"
    goal = data.get("goal") or ""
    profiles = data.get("llm_profile_ids") or ([data["llm_profile_id"]] if data.get("llm_profile_id") else [])
    sources = source_ids(data.get("source_task_ids", []))
    companies = company_ids(data.get("company_ids") or ([data["company_id"]] if data.get("company_id") else []))
    for label, values in (("profile", profiles), ("source task", sources), ("company", companies)):
        if len(set(values)) != len(values) or any(value <= 0 for value in values):
            raise ValueError(f"invalid or duplicate {label} id")
    async with pool().acquire() as db, db.transaction():
        from deadfall.db.lifecycle import lock_task

        # Task insertion emits an event under the global event lock. Finding
        # writers lock their task first, so acquire every source in that order.
        for source_id in sorted(sources):
            await lock_task(db, source_id, shared=True)
        eid = await db.fetchval(
            "INSERT INTO explorations(goal,description) VALUES($1,$2) RETURNING id",
            goal,
            description,
        )
        origin = await db.fetchval(
            "INSERT INTO exploration_nodes(exploration_id,kind,state,payload,origin) "
            "VALUES($1,'fact','origin',$2::jsonb,'system') RETURNING id",
            eid,
            json.dumps({"description": description, "goal": goal, "summary": f"{description}; Goal: {goal}"}),
        )
        goal_id = await db.fetchval(
            "INSERT INTO exploration_nodes(exploration_id,kind,state,payload,origin) "
            "VALUES($1,'goal','open',$2::jsonb,'user') RETURNING id",
            eid,
            json.dumps({"text": goal}),
        )
        await db.execute(
            "INSERT INTO exploration_edges(exploration_id,src_id,dst_id,rel) VALUES($1,$2,$3,'spawns')",
            eid,
            origin,
            goal_id,
        )
        active = profiles[0] if profiles else None
        from deadfall.llmpool.provider import validate_user_agent

        scanner_ua = validate_user_agent(data.get("scanner_user_agent", ""))
        task = await db.fetchrow(
            "INSERT INTO tasks(name,category_id,description,goal,exploration_id,company_id,timeout_seconds,"
            "plan_heartbeat_seconds,plan_quiet_mode,coverage_enabled,llm_rotate,llm_profile_id,active_llm_profile_id,target_gate,scanner_user_agent) "
            "VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$12,$13,$14) RETURNING *",
            (data.get("name") or "").strip(),
            data.get("category_id"),
            description,
            goal,
            eid,
            companies[0] if companies else None,
            max(0, data.get("timeout_seconds") or 0),
            max(600, data.get("plan_heartbeat_seconds") or 600),
            data.get("plan_quiet_mode", True),
            data.get("coverage_enabled", True),
            data.get("llm_rotate", False),
            active,
            data.get("target_gate", False),
            scanner_ua,
        )
        task_id = task["id"]
        from deadfall.notify.events import emit_exploration_broadcast

        await emit_exploration_broadcast(
            db,
            exploration_id=eid,
            node_id=goal_id,
            node_kind="goal",
            state="open",
            payload={"text": goal},
            origin="user",
            task_id=task_id,
            task_name=task["name"],
        )
        for position, profile_id in enumerate(profiles):
            await db.execute(
                "INSERT INTO task_llm_profiles(task_id,profile_id,position) VALUES($1,$2,$3)",
                task_id,
                profile_id,
                position,
            )
        for source_id in sources:
            await db.execute("INSERT INTO task_relations(task_id,source_task_id) VALUES($1,$2)", task_id, source_id)
        for company_id in companies:
            await db.execute(
                "INSERT INTO task_scope(task_id,kind,company_id,source,reason) "
                "VALUES($1,'company',$2,'manual','Linked at creation')",
                task_id,
                company_id,
            )
            await db.execute(
                "UPDATE assets SET task_ids=array_append(task_ids,$1::bigint) "
                "WHERE company_id=$2 AND NOT $1::bigint=ANY(task_ids)",
                task_id,
                company_id,
            )
        for rule in data.get("intercept_rules", []):
            await db.execute(
                "INSERT INTO task_intercept_rules(task_id,enabled,action,kind,pattern,note) VALUES($1,$2,$3,$4,$5,$6)",
                task_id,
                rule.get("enabled", True),
                rule.get("action", "block"),
                rule["kind"],
                rule["pattern"],
                rule.get("note", ""),
            )
        from deadfall.db.task_credentials import upsert as upsert_credential

        for credential in data.get("credentials", []):
            await upsert_credential(task_id, credential, connection=db)
        if data.get("seed_first_intent"):
            intent = await db.fetchval(
                "INSERT INTO exploration_nodes(exploration_id,kind,state,payload,origin) "
                "VALUES($1,'intent','open',$2::jsonb,'system') RETURNING id",
                eid,
                json.dumps({"description": description, "goal": goal}),
            )
            await db.execute(
                "INSERT INTO exploration_edges(exploration_id,src_id,dst_id,rel) VALUES($1,$2,$3,'spawns')",
                eid,
                origin,
                intent,
            )
            await emit_exploration_broadcast(
                db,
                exploration_id=eid,
                node_id=intent,
                node_kind="intent",
                state="open",
                payload={"description": description, "goal": goal},
                origin="system",
                task_id=task_id,
                task_name=task["name"],
            )
        from deadfall.db.target_seed import seed

        await seed(db, task, origin)
    return dict(task)
