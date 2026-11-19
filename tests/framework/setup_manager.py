"""
SetupManager and Task, as in taf's updater tests (taf/tests/test_updater/conftest.py):
a test lists what happens, in order, as tasks; the manager runs them.

    setup = SetupManager(scenario, repo=alice)
    setup.add_task(edit_document, {"path": "a.docx", "message": "edit", "repetitions": 3})
    setup.add_task(push)
    setup.execute_tasks()

A task is any function. The manager passes `repo` (the client given to the
manager), `scenario` and `origin` to the ones whose signature names them,
unless the kwargs already do. `repetitions` runs a task more than once; a task
that takes `i` gets the repetition number (0, 1, ...).
"""

from __future__ import annotations

import inspect
from dataclasses import dataclass, field
from functools import partial
from typing import Any, Callable, Dict, List, Optional


@dataclass
class Task:
    function: Callable
    params: Dict[str, Any] = field(default_factory=dict)
    repetitions: int = 1


class SetupManager:
    def __init__(self, scenario, repo=None):
        self.scenario = scenario
        self.repo = repo
        self.tasks: List[Task] = []
        self.results: List[Any] = []

    def add_task(self, function: Callable, kwargs: Optional[Dict[str, Any]] = None) -> "SetupManager":
        kwargs = dict(kwargs or {})
        repetitions = kwargs.pop("repetitions", 1)
        params = inspect.signature(function).parameters
        for name, value in (("repo", self.repo), ("scenario", self.scenario),
                            ("origin", self.scenario.origin)):
            if name in params and name not in kwargs:
                function = partial(function, **{name: value})
        self.tasks.append(Task(function, kwargs, repetitions))
        return self

    def execute_tasks(self) -> List[Any]:
        """Run the tasks in order; return their results. The task list is
        emptied, so the manager can be reused."""
        results = []
        for task in self.tasks:
            takes_i = "i" in inspect.signature(task.function).parameters
            for i in range(task.repetitions):
                params = {**task.params, "i": i} if takes_i and "i" not in task.params else task.params
                results.append(task.function(**params))
        self.tasks = []
        self.results.extend(results)
        return results
