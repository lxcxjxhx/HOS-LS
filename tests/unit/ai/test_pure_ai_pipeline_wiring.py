"""Regression guard: deterministic Agent 4/5/6 helpers live on the pipeline class."""

from __future__ import annotations

import unittest


class PureAIPipelineWiringTests(unittest.TestCase):
    def test_deterministic_agent_methods_are_class_members(self):
        from src.ai.pure_ai.multi_agent_pipeline import MultiAgentPipeline

        for name in (
            "_synthesize_attack_chains",
            "_run_agent_4",
            "_deterministic_adversarial_check",
            "_run_agent_5",
            "_deterministic_final_decision",
            "_run_agent_6",
        ):
            self.assertTrue(
                callable(getattr(MultiAgentPipeline, name, None)),
                f"MultiAgentPipeline missing class method: {name}",
            )


if __name__ == "__main__":
    unittest.main()
