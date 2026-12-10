"""Compact planning projections; full evidence remains available through detail tools."""

import json
from deadfall.agent.graph_nodes import text


def node_summary(node):
    keys = ("id", "node_id", "finding_id", "finding_node_id", "traffic_count", "traffic_evidence_count",
            "task_id", "intent_id", "kind", "state", "origin", "source", "priority", "inherited", "source_task_id",
            "name", "severity", "vulnclass", "verification_status", "status", "lease_expires_at",
            "blocked_reason", "end_reason")
    summary = text(node)
    return {**{k: node[k] for k in keys if k in node}, "summary": summary[:160] + ("…" if len(summary) > 160 else ""),
            **({"summary_truncated": True} if len(summary) > 160 else {})}


_TERMINAL_INTENT_STATES = frozenset({"done", "blocked", "exhausted", "stopped", "deleted"})


def bounded(view):
    result = dict(view)
    # Never drop live intent IDs merely because newer terminal rows exist; cap only terminal intents.
    own_intents = [i for i in view.get("intents", []) if not i.get("inherited")]
    live_intents = [node_summary(i) for i in own_intents if i.get("state") not in _TERMINAL_INTENT_STATES]
    terminal_intents = [node_summary(i) for i in own_intents if i.get("state") in _TERMINAL_INTENT_STATES]
    if len(terminal_intents) > 40:
        terminal_intents = terminal_intents[-40:]
        result["terminal_intents_truncated"] = True
    result["intents"] = live_intents + terminal_intents
    result["facts"] = [node_summary(f) for f in view.get("facts", []) if not f.get("inherited")][:20]
    all_findings = view.get("findings", [])
    if len(all_findings) > 60:
        result["findings_truncated"] = True
    result["findings"] = [node_summary(f) for f in all_findings[:60]]
    result["assets"] = [{k: a.get(k) for k in ("id", "type", "url", "domain", "ip", "company_id")} for a in view.get("assets", [])[:100]]
    total, sources = 0, []
    for source in view.get("source_context", []):
        entry = {"task_id": source["task_id"], "nodes": [], "edges": [], "truncated": False}
        for node in source["nodes"]:
            item = node_summary(node)
            if len(json.dumps({**entry, "nodes": [*entry["nodes"], item]}, default=str)) > 8000:
                entry["truncated"] = True
                break
            entry["nodes"].append(item)
        ids = {n["id"] for n in entry["nodes"]}
        for edge in source["edges"]:
            if edge["src_id"] not in ids or edge["dst_id"] not in ids:
                continue
            if len(json.dumps({**entry, "edges": [*entry["edges"], edge]}, default=str)) > 8000:
                entry["truncated"] = True
                break
            entry["edges"].append(edge)
        size = len(json.dumps(entry, default=str))
        if total + size > 48000:
            result["sources_truncated"] = True
            break
        total += size
        sources.append(entry)
    result["source_context"] = sources
    # Inherited content appears only in the bounded source projection.
    result["intents"] = [i for i in result["intents"] if not i.get("inherited")]
    result["edges"] = [e for e in view.get("edges", []) if not e.get("inherited")]
    return result
