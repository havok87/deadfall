"""Built-in agent metadata and the prompt variables exposed by the editor."""

AGENTS = {
    "goals": ("Goal Decomposer", "Breaks a task goal into independent, verifiable sub-goals."),
    "planner": ("Planner", "Reads the task graph, judges goals and dispatches uncovered exploration directions."),
    "worker": ("Worker", "Executes one intent and records discovered facts, assets and verified findings."),
    "mainagent": ("Main", "Helps the operator inspect progress and steer the current task."),
    "auto": ("Auto", "Platform operations assistant for tasks, assets, skills, tools and MCP servers."),
    "pentest": (
        "Penetration Testing",
        "Solo testing agent that plans, executes and verifies an authorized engagement.",
    ),
    "reporter": ("Reporter", "Reviews evidence and prepares finding reports."),
    "retester": ("Retester", "Retests findings and records verification results."),
    "main": ("Main", "Task assistant; compatibility alias for the main agent."),
    "assistant": ("Assistant", "General assistant for authorized security research."),
}

VARIABLES = {
    "goals": [
        ("EngagementDescription", "Task description and background", "Test the example.com site", "exploration"),
    ],
    "planner": [
        ("Goal", "Overall task goal", "Assess the example.com site", "exploration"),
        ("AssetSummary", "Asset count and type distribution", "domain:3 ip:5 site:2", "distilled"),
    ],
    "mainagent": [
        ("Goal", "Current task goal", "Assess the example.com site", "exploration"),
        ("AssetSummary", "Asset count and type distribution", "domain:3 ip:5", "distilled"),
        ("FindingsSummary", "Confirmed finding counts by severity", "high:1 medium:2", "distilled"),
    ],
    "worker": [
        ("ProxyAddr", "Recording proxy address", "127.0.0.1:8080", "runtime"),
        ("WorkerName", "Worker identifier", "worker-1", "runtime"),
    ],
}

GLOBAL_VARIABLES = [
    {
        "name": "Now",
        "description": "Current server time, refreshed for each run",
        "example": "2026-11-07 12:00:00 UTC",
        "source": "runtime",
    },
    {
        "name": "DataDir",
        "description": "Server data root; task and conversation artifacts live beneath it",
        "example": "/app/data",
        "source": "runtime",
    },
]

WRAPUP_TURNS = 10
WRAPUP = {
    "worker": (
        "Your run budget is exhausted. Do not start new commands or probes. "
        "Persist all identified assets, facts and confirmed findings, then summarize the verified results "
        "in one standalone sentence."
    ),
    "planner": (
        "This planning round's budget is exhausted; the task continues. Persist conclusions from this round: "
        "submit already identified intents, mark goals proven by evidence, and save serial plans with TodoWrite. "
        "Do not invent intents just to wrap up. Finish without a summary."
    ),
    "mainagent": (
        "This interaction's budget is exhausted. Do not start new work. Summarize progress, key conclusions "
        "and the suggested next step in one standalone sentence."
    ),
}
GENERIC_WRAPUP = (
    "Your run budget is exhausted. Persist completed results, then summarize what you did "
    "and the key conclusions in one standalone sentence."
)
TASK_TIMEOUT_WRAPUP = {
    "worker": (
        "The entire task has reached its deadline. Do not start new commands or probes. Persist all identified "
        "assets, facts and confirmed findings, then summarize the verified conclusions in one standalone sentence."
    ),
    "planner": (
        "The entire task has reached its deadline. Review all facts and findings and mark goals proven by evidence. "
        "Do not generate new intents; they will not be executed. Finish after the final goal judgment."
    ),
}
