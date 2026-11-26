from __future__ import annotations

import asyncio
import os
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import yaml

from app import authorization, pipelines
from app.models import ScopeTarget
from app.pipelines import (
    Pipeline,
    PipelineBusyError,
    PipelineContext,
    PipelineRunner,
    PipelineStep,
    StepFailure,
    _eval_condition,
    approve_pipeline_step,
    delete_pipeline,
    deny_pipeline_step,
    get_pipeline,
    get_pipeline_path,
    list_pipeline_approvals,
    list_pipeline_runs,
    request_cancel_pipeline_run,
    resolve_template,
    run_pipeline,
    save_pipeline,
)
from app.tests._support import install_test_store


def _pipeline(*steps: PipelineStep, **kwargs) -> Pipeline:
    if "steps" in kwargs:
        steps = tuple(kwargs.pop("steps"))
    return Pipeline(name=kwargs.pop("name", "test-pipeline"), steps=list(steps), **kwargs)


def _step(step_id: str, step_type: str, **kwargs) -> PipelineStep:
    return PipelineStep(id=step_id, type=step_type, **kwargs)


def _fake_client(content: str = "hello"):
    class _Client:
        model = "fake-model"

        def chat(self, messages, **kwargs):  # noqa: ANN001
            return SimpleNamespace(
                choices=[SimpleNamespace(message=SimpleNamespace(content=content))]
            )

    return _Client()


class PipelineTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self._old_pipelines_dir = os.environ.get("PIPELINES_DIR")
        os.environ["PIPELINES_DIR"] = self.tmp.name
        self.store = install_test_store()
        pipelines.store = self.store
        authorization.store = self.store
        self.store.current_turn_intent = "analysis_only"

    def tearDown(self) -> None:
        if self._old_pipelines_dir is None:
            os.environ.pop("PIPELINES_DIR", None)
        else:
            os.environ["PIPELINES_DIR"] = self._old_pipelines_dir
        self.tmp.cleanup()

    def _save(self, pipeline: Pipeline) -> str:
        save_pipeline(pipeline)
        return pipeline.name

    def _ctx(self, pipeline: Pipeline, **kwargs) -> PipelineContext:
        return PipelineContext(pipeline=pipeline, **kwargs)


# ---------------------------------------------------------------------------
# Templating
# ---------------------------------------------------------------------------


class TemplateTest(PipelineTestCase):
    def test_nested_and_typed_placeholders(self) -> None:
        pl = _pipeline(_step("a", "notify", message="x"))
        ctx = self._ctx(
            pl,
            target="https://Example.COM/path",
            target_host="example.com",
            variables={"x": {"y": 3}, "sid": "a", "items": [1, 2]},
            step_outputs={"a": {"result": {"n": 6}}},
        )
        self.assertEqual(resolve_template("{var:x.y}", ctx), 3)
        self.assertEqual(resolve_template("{var:items}", ctx), [1, 2])
        self.assertEqual(resolve_template("{step:{var:sid}.result.n}", ctx), 6)
        self.assertEqual(resolve_template("host={target_host}", ctx), "host=example.com")
        self.assertEqual(resolve_template("{var:missing}", ctx), None)
        self.assertEqual(resolve_template("{{literal}}", ctx), "{literal}")
        # parentesi non bilanciate restano letterali
        self.assertEqual(resolve_template("a { b", ctx), "a { b")


# ---------------------------------------------------------------------------
# Condition parser
# ---------------------------------------------------------------------------


class ConditionTest(PipelineTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.pl = _pipeline(_step("a", "notify", message="x"))
        self.ctx = self._ctx(
            self.pl,
            variables={"flag": True, "n": 5, "name": "abc", "items": [1, 2, 3]},
        )

    def _eval(self, expr: str) -> bool:
        return _eval_condition(expr, self.ctx)

    def test_quoted_string_equality(self) -> None:
        self.assertTrue(self._eval('"abc" == "abc"'))
        self.assertFalse(self._eval('"abc" == "def"'))

    def test_bool_comparison(self) -> None:
        self.assertTrue(self._eval("{var:flag} == true"))
        self.assertFalse(self._eval("{var:flag} == false"))
        self.assertTrue(self._eval("{var:flag} != false"))

    def test_missing_variable_is_false(self) -> None:
        self.assertFalse(self._eval("{var:missing} == 1"))
        self.assertFalse(self._eval("{var:missing}"))
        self.assertTrue(self._eval("{var:missing} != 1"))

    def test_logic_and_parentheses(self) -> None:
        self.assertTrue(self._eval("{var:n} > 3 and {var:flag} == true"))
        self.assertTrue(self._eval("not ({var:n} < 3)"))
        self.assertTrue(self._eval("({var:n} == 1 or {var:n} == 5) and true"))
        self.assertFalse(self._eval("({var:n} == 1 or {var:n} == 2) and true"))

    def test_membership_and_contains(self) -> None:
        self.assertTrue(self._eval("{var:n} in [1, 5, 9]"))
        self.assertTrue(self._eval("{var:n} not in [1, 2]"))
        self.assertTrue(self._eval("{var:name} contains 'b'"))
        self.assertTrue(self._eval("{var:name} startswith 'ab'"))
        self.assertTrue(self._eval("{var:name} endswith 'bc'"))
        self.assertTrue(self._eval("{var:items} contains 2"))

    def test_invalid_expression_raises(self) -> None:
        with self.assertRaises(Exception):
            self._eval("{var:n} >")


# ---------------------------------------------------------------------------
# Validation / storage
# ---------------------------------------------------------------------------


class ValidationStorageTest(PipelineTestCase):
    def test_duplicate_step_id(self) -> None:
        with self.assertRaises(ValueError):
            _pipeline(_step("a", "notify"), _step("a", "notify"))

    def test_invalid_step_id(self) -> None:
        with self.assertRaises(ValueError):
            _step("bad id!", "notify")

    def test_required_fields(self) -> None:
        with self.assertRaises(ValueError):
            _step("t", "tool")
        with self.assertRaises(ValueError):
            _step("c", "condition")
        with self.assertRaises(ValueError):
            _step("l", "loop")

    def test_unknown_dependency(self) -> None:
        step = _step("a", "notify", cond={"depends_on": ["missing"]})
        with self.assertRaises(ValueError):
            _pipeline(step)

    def test_dependency_cycle(self) -> None:
        a = _step("a", "notify", cond={"depends_on": ["b"]})
        b = _step("b", "notify", cond={"depends_on": ["a"]})
        with self.assertRaises(ValueError):
            _pipeline(a, b)

    def test_save_get_list_delete_and_atomic_write(self) -> None:
        name = self._save(_pipeline(name="my-pipeline", steps=[_step("a", "notify")]))
        self.assertEqual(name, "my-pipeline")
        self.assertIsNotNone(get_pipeline("my-pipeline"))
        self.assertIsNotNone(get_pipeline_path("my-pipeline"))
        self.assertTrue(any(p["name"] == "my-pipeline" for p in pipelines.list_pipelines()))
        self.assertFalse(any(p.name.endswith(".tmp") for p in Path(self.tmp.name).iterdir()))
        self.assertTrue(delete_pipeline("my-pipeline"))
        self.assertIsNone(get_pipeline("my-pipeline"))

    def test_yml_file_is_found(self) -> None:
        path = Path(self.tmp.name) / "other.yml"
        path.write_text(yaml.safe_dump({"name": "other", "steps": [{"id": "a", "type": "notify"}]}), encoding="utf-8")
        self.assertEqual(get_pipeline_path("other"), path)
        self.assertEqual(get_pipeline("other").name, "other")

    def test_duplicate_name_rejected(self) -> None:
        self._save(_pipeline(name="dup", steps=[_step("a", "notify")]))
        (Path(self.tmp.name) / "other-file.yaml").write_text(
            yaml.safe_dump({"name": "dup", "steps": [{"id": "b", "type": "notify"}]}),
            encoding="utf-8",
        )
        with self.assertRaises(ValueError):
            save_pipeline(_pipeline(name="dup", steps=[_step("c", "notify")]))


# ---------------------------------------------------------------------------
# Runner: tool, retries, scripts
# ---------------------------------------------------------------------------


class ToolAndFailureTest(PipelineTestCase):
    def test_tool_runs_inline_and_output_is_usable(self) -> None:
        calls: list[tuple[str, dict]] = []

        def fake_inline(tool_name, args):  # noqa: ANN001
            calls.append((tool_name, args))
            return {"ok": True, "value": 7}

        pipeline = _pipeline(
            _step("t", "tool", tool_name="fake_tool", args={"host": "{target_host}"}),
            _step("v", "transform", set_var="got", value="{step:t.result.value}"),
        )
        self._save(pipeline)
        with patch("app.authorization.dispatch_tool_call_inline", side_effect=fake_inline):
            ctx = asyncio.run(run_pipeline(pipeline.name, target="https://example.com"))

        self.assertEqual(ctx.status, "done")
        self.assertEqual(calls, [("fake_tool", {"host": "example.com"})])
        self.assertEqual(ctx.variables["got"], 7)
        # nessuna Operation creata: l'esecuzione è inline
        self.assertEqual(self.store.list_operations(), [])

    def test_tool_error_triggers_retries_and_uniform_failure(self) -> None:
        calls = {"n": 0}

        def fake_inline(tool_name, args):  # noqa: ANN001
            calls["n"] += 1
            return {"error": "boom"}

        pipeline = _pipeline(
            _step(
                "t", "tool", tool_name="fake_tool",
                on_failure="retry", retries=2, retry_delay_seconds=0,
            )
        )
        self._save(pipeline)
        with patch("app.authorization.dispatch_tool_call_inline", side_effect=fake_inline):
            ctx = asyncio.run(run_pipeline(pipeline.name))

        self.assertEqual(calls["n"], 3)
        self.assertEqual(ctx.status, "error")
        self.assertEqual(ctx.step_status["t"], "error")
        self.assertIn("boom", ctx.step_outputs["t"]["error"])

    def test_on_failure_continue_keeps_pipeline_going(self) -> None:
        def fake_inline(tool_name, args):  # noqa: ANN001
            return {"error": "boom"}

        pipeline = _pipeline(
            _step("t", "tool", tool_name="fake_tool", on_failure="continue"),
            _step("n", "notify", message="after"),
        )
        self._save(pipeline)
        with patch("app.authorization.dispatch_tool_call_inline", side_effect=fake_inline):
            ctx = asyncio.run(run_pipeline(pipeline.name))

        self.assertEqual(ctx.step_status["n"], "done")
        # lo stato finale riflette l'errore anche con on_failure: continue
        self.assertEqual(ctx.status, "error")

    def test_script_retry_is_not_dead(self) -> None:
        script = Path(self.tmp.name) / "flaky.sh"
        script.write_text(
            "#!/bin/sh\n"
            "f=\"$0.count\"\n"
            "if [ -f \"$f\" ]; then exit 0; fi\n"
            "echo x > \"$f\"\n"
            "exit 3\n",
            encoding="utf-8",
        )
        script.chmod(0o755)
        pipeline = _pipeline(
            _step(
                "s", "script", script=str(script),
                on_failure="retry", retries=1, retry_delay_seconds=0,
            )
        )
        self._save(pipeline)
        ctx = asyncio.run(run_pipeline(pipeline.name))

        self.assertEqual(ctx.status, "done")
        self.assertEqual(ctx.step_status["s"], "done")
        self.assertEqual(ctx.step_outputs["s"]["returncode"], 0)

    def test_assert_failure_is_a_step_error(self) -> None:
        pipeline = _pipeline(
            _step("a", "assert", condition="1 == 2", message="nope", on_failure="continue")
        )
        self._save(pipeline)
        ctx = asyncio.run(run_pipeline(pipeline.name))
        self.assertEqual(ctx.step_status["a"], "error")
        self.assertEqual(ctx.status, "error")


# ---------------------------------------------------------------------------
# Runner: parallel, loop, dry-run, agent, subpipeline
# ---------------------------------------------------------------------------


class AdvancedRunnerTest(PipelineTestCase):
    def test_parallel_runs_concurrently_and_merges_branch_state(self) -> None:
        pipeline = _pipeline(
            _step(
                "p", "parallel",
                parallel=[
                    _step("a", "wait", seconds=0.4),
                    _step("b", "wait", seconds=0.4),
                ],
            ),
            _step("va", "transform", set_var="from_a", value="A"),
            _step("vb", "transform", set_var="from_b", value="B"),
        )
        self._save(pipeline)
        started = time.monotonic()
        ctx = asyncio.run(run_pipeline(pipeline.name))
        elapsed = time.monotonic() - started

        self.assertEqual(ctx.status, "done")
        self.assertLess(elapsed, 0.75)
        self.assertEqual(ctx.step_status["a"], "done")
        self.assertEqual(ctx.step_status["b"], "done")
        self.assertEqual(ctx.variables["from_a"], "A")
        self.assertEqual(ctx.variables["from_b"], "B")

    def test_parallel_merge_does_not_clobber_other_branch_variables(self) -> None:
        pipeline = _pipeline(
            _step(
                "p", "parallel",
                parallel=[
                    _step("a", "transform", set_var="shared", value="from_a"),
                    _step("b", "wait", seconds=0.05),
                ],
            )
        )
        self._save(pipeline)
        ctx = asyncio.run(run_pipeline(pipeline.name))
        self.assertEqual(ctx.variables["shared"], "from_a")

    def test_loop_collect_and_break(self) -> None:
        pipeline = _pipeline(
            _step(
                "l", "loop",
                over="{var:items}",
                **{"as": "item"},
                max_iterations=10,
                collect="collected",
                collect_value="{loop.item}",
                break_if="{loop.index} == 1",
                steps=[_step("n", "notify", message="{loop.item}")],
            ),
            variables={"items": [1, 2, 3]},
        )
        self._save(pipeline)
        ctx = asyncio.run(run_pipeline(pipeline.name))
        self.assertEqual(ctx.status, "done")
        self.assertEqual(ctx.variables["collected"], [1, 2])
        self.assertEqual(ctx.step_outputs["l"]["iterations"], 2)

    def test_loop_over_dict_exposes_key_and_value(self) -> None:
        pipeline = _pipeline(
            _step(
                "l", "loop",
                over="{var:m}",
                **{"as": "item"},
                collect="keys",
                collect_value="{loop.key}",
                steps=[_step("n", "notify", message="{loop.value}")],
            ),
            variables={"m": {"a": 1, "b": 2}},
        )
        self._save(pipeline)
        ctx = asyncio.run(run_pipeline(pipeline.name))
        self.assertEqual(ctx.variables["keys"], ["a", "b"])

    def test_dry_run_plans_nested_steps_without_side_effects(self) -> None:
        calls = {"n": 0}

        def fake_inline(tool_name, args):  # noqa: ANN001
            calls["n"] += 1
            return {"ok": True}

        pipeline = _pipeline(
            _step(
                "c", "condition", **{"if": "true"},
                then=[_step("t", "tool", tool_name="fake_tool")],
            )
        )
        self._save(pipeline)
        with patch("app.authorization.dispatch_tool_call_inline", side_effect=fake_inline):
            ctx = asyncio.run(run_pipeline(pipeline.name, dry_run=True))

        self.assertEqual(calls["n"], 0)
        self.assertEqual(ctx.status, "done")
        self.assertEqual({p["id"] for p in ctx.plan}, {"c", "t"})
        self.assertEqual(ctx.step_status["t"], "dry_run")

    def test_agent_step_uses_role_client(self) -> None:
        pipeline = _pipeline(
            _step("a", "agent", prompt="ciao {target_host}", agent_role="analysis")
        )
        self._save(pipeline)
        with patch("app.pipelines._llm_client_for_role", return_value=_fake_client("risposta")):
            ctx = asyncio.run(run_pipeline(pipeline.name, target="https://example.com"))

        self.assertEqual(ctx.status, "done")
        self.assertEqual(ctx.step_outputs["a"]["content"], "risposta")
        self.assertEqual(ctx.step_outputs["a"]["role"], "analysis")

    def test_subpipeline_respects_continue_on_error(self) -> None:
        sub = _pipeline(
            name="sub-continue",
            on_error="continue",
            steps=[_step("bad", "assert", condition="1 == 2", on_failure="stop")],
        )
        self._save(sub)
        parent = _pipeline(
            name="parent",
            steps=[_step("sub", "subpipeline", pipeline_name="sub-continue")],
        )
        self._save(parent)
        ctx = asyncio.run(run_pipeline("parent"))

        # lo step sub non propaga un'eccezione perché la sub ha on_error: continue
        self.assertEqual(ctx.step_status["sub"], "done")
        # ma lo stato aggregato resta error per lo step fallito della sub
        self.assertEqual(ctx.status, "error")
        self.assertEqual(ctx.step_status["bad"], "error")

    def test_subpipeline_inherits_parent_target_by_default(self) -> None:
        calls: list[dict] = []

        def fake_inline(tool_name, args):  # noqa: ANN001
            calls.append(args)
            return {"ok": True}

        sub = _pipeline(
            name="sub-inherit-target",
            steps=[_step("probe", "tool", tool_name="fake_tool", args={"host": "{target_host}"})],
        )
        self._save(sub)
        parent = _pipeline(
            name="parent-inherit-target",
            steps=[_step("sub", "subpipeline", pipeline_name="sub-inherit-target")],
        )
        self._save(parent)

        with patch("app.authorization.dispatch_tool_call_inline", side_effect=fake_inline):
            ctx = asyncio.run(run_pipeline("parent-inherit-target", target="https://app.example.com"))

        self.assertEqual(ctx.status, "done")
        self.assertEqual(calls, [{"host": "app.example.com"}])

    def test_subpipeline_target_can_change_per_loop_iteration(self) -> None:
        calls: list[str] = []

        def fake_inline(tool_name, args):  # noqa: ANN001
            calls.append(args["host"])
            return {"ok": True}

        sub = _pipeline(
            name="sub-per-host",
            steps=[_step("probe", "tool", tool_name="fake_tool", args={"host": "{target_host}"})],
        )
        self._save(sub)
        parent = _pipeline(
            name="parent-per-host",
            variables={"hosts": ["https://a.example.com/x", "b.example.com:8443"]},
            steps=[
                _step(
                    "each",
                    "loop",
                    over="{var:hosts}",
                    **{"as": "host"},
                    steps=[
                        _step(
                            "sub",
                            "subpipeline",
                            pipeline_name="sub-per-host",
                            target="{loop.item}",
                        )
                    ],
                )
            ],
        )
        self._save(parent)

        with patch("app.authorization.dispatch_tool_call_inline", side_effect=fake_inline):
            ctx = asyncio.run(run_pipeline("parent-per-host"))

        self.assertEqual(ctx.status, "done")
        self.assertEqual(calls, ["a.example.com", "b.example.com"])

    def test_subpipeline_explicit_empty_target_is_an_error(self) -> None:
        sub = _pipeline(
            name="sub-empty-target",
            steps=[_step("n", "notify", message="ok")],
        )
        self._save(sub)
        parent = _pipeline(
            name="parent-empty-target",
            steps=[
                _step(
                    "sub",
                    "subpipeline",
                    pipeline_name="sub-empty-target",
                    target="{var:missing}",
                )
            ],
        )
        self._save(parent)

        ctx = asyncio.run(run_pipeline("parent-empty-target", target="https://app.example.com"))

        self.assertEqual(ctx.status, "error")
        self.assertEqual(ctx.step_status["sub"], "error")
        self.assertIn("target esplicito vuoto", ctx.step_outputs["sub"]["error"])


# ---------------------------------------------------------------------------
# Approvals / cancellation / registry
# ---------------------------------------------------------------------------


class ApprovalAndRunTest(PipelineTestCase):
    def test_approval_approve(self) -> None:
        async def scenario():
            pipeline = _pipeline(
                _step("gate", "notify", message="ok", gate="approval", description="conferma")
            )
            self._save(pipeline)
            runner = PipelineRunner(pipeline)
            task = asyncio.create_task(runner.run())
            for _ in range(100):
                if any(a["run_id"] == runner.ctx.run_id for a in list_pipeline_approvals()):
                    break
                await asyncio.sleep(0.02)
            else:
                self.fail("approvazione non registrata")
            self.assertTrue(approve_pipeline_step(runner.ctx.run_id, "gate"))
            return await task

        ctx = asyncio.run(scenario())
        self.assertEqual(ctx.status, "done")
        self.assertEqual(ctx.step_status["gate"], "done")

    def test_approval_deny_skips_step(self) -> None:
        async def scenario():
            pipeline = _pipeline(
                _step("gate", "notify", message="ok", gate="approval")
            )
            self._save(pipeline)
            runner = PipelineRunner(pipeline)
            task = asyncio.create_task(runner.run())
            for _ in range(100):
                if any(a["run_id"] == runner.ctx.run_id for a in list_pipeline_approvals()):
                    break
                await asyncio.sleep(0.02)
            else:
                self.fail("approvazione non registrata")
            self.assertTrue(deny_pipeline_step(runner.ctx.run_id, "gate"))
            return await task

        ctx = asyncio.run(scenario())
        self.assertEqual(ctx.status, "done")
        self.assertEqual(ctx.step_status["gate"], "skipped")

    def test_cancel_running_pipeline(self) -> None:
        async def scenario():
            pipeline = _pipeline(_step("w", "wait", seconds=5))
            self._save(pipeline)
            runner = PipelineRunner(pipeline)
            task = asyncio.create_task(runner.run())
            await asyncio.sleep(0.1)
            self.assertTrue(request_cancel_pipeline_run(runner.ctx.run_id))
            return await task

        ctx = asyncio.run(scenario())
        self.assertEqual(ctx.status, "cancelled")

    def test_runs_are_listed_and_persisted(self) -> None:
        async def scenario():
            pipeline = _pipeline(_step("n", "notify", message="ok"))
            self._save(pipeline)
            return await run_pipeline(pipeline.name)

        ctx = asyncio.run(scenario())
        runs = list_pipeline_runs()
        self.assertTrue(any(r["run_id"] == ctx.run_id for r in runs))
        persisted = self.store.get_kv(f"pipeline_run.{ctx.run_id}")
        self.assertIsNotNone(persisted)
        self.assertEqual(persisted["status"], "done")


# ---------------------------------------------------------------------------
# Inline tool dispatch keeps scope enforcement
# ---------------------------------------------------------------------------


class InlineDispatchTest(PipelineTestCase):
    def test_inline_dispatch_bypasses_gates_but_enforces_scope(self) -> None:
        calls: list[dict] = []

        def fn(**kwargs):  # noqa: ANN001
            calls.append(kwargs)
            return {"ok": True}

        spec = SimpleNamespace(name="run_port_scan", category="offensive", fn=fn)
        self.store.add_scope_target(ScopeTarget(pattern="in.example"))

        with patch("app.authorization._get_spec", return_value=spec), patch(
            "app.authorization.sitemap.ingest_tool_result", return_value=None
        ):
            ok = authorization.dispatch_tool_call_inline(
                "run_port_scan", {"target": "in.example"}
            )
            blocked = authorization.dispatch_tool_call_inline(
                "run_port_scan", {"target": "out.example"}
            )

        self.assertEqual(ok, {"ok": True})
        self.assertEqual(len(calls), 1)
        self.assertEqual(blocked.get("status"), "blocked_out_of_scope")
        self.assertEqual(len(calls), 1)


if __name__ == "__main__":
    unittest.main()
