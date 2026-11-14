"""Optional task -> worker budgets; wall-clock limits remain in TaskClock."""

import math
import os
import threading
from dataclasses import dataclass

UNLIMITED = math.inf
WRITEBACK = {
    "record_fact",
    "insert_assets",
    "insert_asset",
    "report_finding",
    "insert_finding",
    "update_finding_report",
    "record_coverage",
}
WRAPUP = (
    "The task token/turn budget is exhausted. Do not create or dispatch more work. "
    "Persist existing evidence, use prove_goal only for goals supported by observed evidence, "
    "and summarize the result and remaining coverage gaps."
)
WORKER_WRAPUP = (
    "This intent's token/turn budget is exhausted. Do not run further commands or probes. "
    "Persist existing facts, assets, findings and coverage, then summarize the result."
)


@dataclass(frozen=True)
class Limits:
    tokens: int | float = UNLIMITED
    turns: int | float = UNLIMITED

    @classmethod
    def configured(cls, tokens=0, turns=0):
        return cls(tokens if tokens > 0 else UNLIMITED, turns if turns > 0 else UNLIMITED)

    def remaining(self, spent):
        return Limits(max(0, self.tokens - spent.tokens), max(0, self.turns - spent.turns))

    def minimum(self, other):
        return Limits(min(self.tokens, other.tokens), min(self.turns, other.turns))

    @property
    def exhausted(self):
        return self.tokens <= 0 or self.turns <= 0


def from_env():
    def number(key):
        try:
            return int(os.getenv("DEADFALL_" + key, os.getenv("ARTEX_" + key, "0")).strip())
        except ValueError:
            return 0

    task = Limits.configured(number("TASK_BUDGET_TOKENS"), number("TASK_BUDGET_TURNS"))
    intent = Limits.configured(number("INTENT_BUDGET_TOKENS"), number("INTENT_BUDGET_TURNS"))
    return None if task == intent == Limits() else Ledger(task, intent)


class BudgetReached(Exception):
    pass


class Ledger:
    def __init__(self, task, intent):
        self.task, self.intent = task, intent
        self.spent, self.worker_spent = Limits(0, 0), Limits(0, 0)
        self.worker_runs, self.calls = 0, 0
        self.wrapup = False
        self.active = set()
        self.lock = threading.RLock()

    @property
    def margin(self):
        return Limits(
            0 if self.task.tokens == UNLIMITED else max(self.task.tokens // 20, 20_000),
            0 if self.task.turns == UNLIMITED else max(self.task.turns // 20, 2),
        )

    def remaining(self):
        with self.lock:
            return self.task.remaining(self.spent)

    @property
    def exhausted(self):
        return self.remaining().exhausted

    def estimate(self):
        estimate = (
            Limits(50_000, 10)
            if not self.worker_runs
            else Limits(
                max(1, self.worker_spent.tokens // self.worker_runs),
                max(1, self.worker_spent.turns // self.worker_runs),
            )
        )
        return estimate.minimum(self.intent)

    def can_dispatch(self):
        with self.lock:
            remaining, margin, estimate = self.remaining(), self.margin, self.estimate()
            # Reserve estimated cost for workers already admitted but not finished.
            reserved = Limits(
                sum(max(0, estimate.tokens - m.spent.tokens) for m in self.active),
                sum(max(0, estimate.turns - m.spent.turns) for m in self.active),
            )
            available = remaining.remaining(reserved)
            return not self.wrapup and (
                available.tokens > margin.tokens
                and available.turns > margin.turns
                and available.tokens >= estimate.tokens
                and available.turns >= estimate.turns
            )

    def record(self, tokens, turns=1):
        with self.lock:
            self.spent = Limits(self.spent.tokens + max(0, tokens), self.spent.turns + turns)
            self.calls += turns

    def start_intent(self):
        with self.lock:
            if not self.can_dispatch():
                return None
            meter = IntentMeter(self)
            self.active.add(meter)
            return meter

    def begin_wrapup(self):
        with self.lock:
            first = not self.wrapup
            self.wrapup = True
            return first

    def line(self):
        remaining = self.remaining()

        def show(value):
            return "unlimited" if value == UNLIMITED else str(value)

        return f"[Task budget] remaining: {show(remaining.tokens)} tokens, {show(remaining.turns)} turns"


class IntentMeter:
    def __init__(self, ledger):
        self.ledger, self.spent, self.calls = ledger, Limits(0, 0), 0
        self.finished = False

    def record(self, tokens, turns=1):
        with self.ledger.lock:
            self.spent = Limits(self.spent.tokens + max(0, tokens), self.spent.turns + turns)
            self.calls += turns
            self.ledger.record(tokens, turns)

    def remaining(self):
        with self.ledger.lock:
            parent = Limits(0, 0) if self.ledger.wrapup else self.ledger.remaining().remaining(self.ledger.margin)
            return self.ledger.intent.remaining(self.spent).minimum(parent)

    @property
    def exhausted(self):
        return self.remaining().exhausted

    def finish(self):
        with self.ledger.lock:
            if self.finished:
                return
            self.finished = True
            self.ledger.active.discard(self)
            if not self.calls:
                return
            self.ledger.worker_runs += 1
            old = self.ledger.worker_spent
            self.ledger.worker_spent = Limits(old.tokens + self.spent.tokens, old.turns + self.spent.turns)
