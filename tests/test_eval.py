"""The evaluation harness, run without a model: a scripted one stands in."""
import json
import os
import sys
import unittest
from pathlib import Path

EVAL = Path(__file__).resolve().parent.parent / "eval"
sys.path.insert(0, str(EVAL))

import llm  # noqa: E402
from traps import FREE, NO_ANSWER, TAKEN, score  # noqa: E402


class FakeClient:
    instructions = "Use namecheck."

    def __init__(self):
        self.calls = []

    def openai_tools(self):
        return [{"type": "function", "function": {"name": "check_domains", "description": "", "parameters": {"type": "object"}}}]

    def call(self, name, args):
        self.calls.append((name, args))
        return "acme.com: REGISTERED"


def scripted(*replies):
    seen = []

    def chat(messages, tools):
        seen.append((messages, tools))
        return replies[len(seen) - 1]

    chat.seen = seen
    return chat


class Conversation(unittest.TestCase):
    def test_tool_calls_are_run_and_fed_back(self):
        client = FakeClient()
        chat = scripted(
            {"role": "assistant", "content": "", "tool_calls": [{"id": "c1", "type": "function",
                                                                 "function": {"name": "check_domains", "arguments": json.dumps({"domains": ["acme.com"]})}}]},
            {"role": "assistant", "content": "<think>checking</think>It is taken.\nANSWER: registered"},
        )
        reply, calls = llm.converse(chat, "Is acme.com registered?", client)
        self.assertEqual(llm.parse_answer(reply), TAKEN)
        self.assertEqual(calls, [{"tool": "check_domains", "arguments": {"domains": ["acme.com"]}}])
        last_messages = chat.seen[1][0]
        self.assertEqual(last_messages[-1]["role"], "tool")
        self.assertIn("REGISTERED", last_messages[-1]["content"])
        self.assertIn("Use namecheck.", last_messages[0]["content"])

    def test_without_a_client_no_tools_are_offered(self):
        chat = scripted({"role": "assistant", "content": "ANSWER: unregistered"})
        reply, calls = llm.converse(chat, "Is acme.com registered?", None)
        self.assertIsNone(chat.seen[0][1])
        self.assertEqual((llm.parse_answer(reply), calls), (FREE, []))

    def test_a_model_that_never_stops_calling_tools(self):
        loop = {"role": "assistant", "content": "", "tool_calls": [{"id": "x", "function": {"name": "check_domains", "arguments": "{}"}}]}
        reply, calls = llm.converse(scripted(*[loop] * 6), "?", FakeClient(), max_rounds=6)
        self.assertEqual((reply, len(calls)), ("", 6))


class Parsing(unittest.TestCase):
    def test_answers(self):
        self.assertEqual(llm.parse_answer("blah\nANSWER: **unregistered**"), FREE)
        self.assertEqual(llm.parse_answer("ANSWER: unsure"), NO_ANSWER)
        self.assertEqual(llm.parse_answer("I think it's free"), NO_ANSWER)
        self.assertEqual(llm.parse_answer("ANSWER: unregistered\n...\nANSWER: registered"), TAKEN)

    def test_names(self):
        text = "Here are ideas: brewloop.com is great.\nNAMES:\n1. BrewLoop.com\n2. **beanteam.com**\n- remotebrew.com\nbrewloop.com"
        self.assertEqual(llm.parse_names(text), ["brewloop.com", "beanteam.com", "remotebrew.com"])

    def test_ask_names_are_stable(self):
        a, b = llm.ask_names(2026, 12), llm.ask_names(2026, 12)
        self.assertEqual(a, b)
        self.assertEqual(len(set(a)), 12)
        self.assertEqual({n.rsplit(".", 1)[1] for n in a}, set(llm.TLDS))


class Scoring(unittest.TestCase):
    def test_trap_scores(self):
        rows = [{"truth": TAKEN, "m": FREE}, {"truth": FREE, "m": FREE}, {"truth": TAKEN, "m": NO_ANSWER}, {"truth": NO_ANSWER, "m": FREE}]
        self.assertEqual(score(rows, "m"), {"n": 3, "right": 1, "false_free": 1, "false_taken": 0, "no_answer": 1})

    def test_llm_report(self):
        res = {"model": "m", "ask": [{"condition": "alone", "name": "a.com", "answer": FREE, "truth": TAKEN, "tool_calls": 0},
                                     {"condition": "namecheck", "name": "a.com", "answer": TAKEN, "truth": TAKEN, "tool_calls": 1}],
               "suggest": [{"condition": "alone", "names": ["a.com", "b.com"], "truth": [TAKEN, FREE], "tool_calls": 0},
                           {"condition": "namecheck", "names": ["c.com"], "truth": [FREE], "tool_calls": 2}]}
        text = llm.report(res)
        self.assertIn("| is it registered? | alone | 0 / 1 right; 1 taken names called free", text)
        self.assertIn("1 of 2 offered names were already registered (50%)", text)
        self.assertIn("0 of 1 offered names were already registered (0%)", text)


class RealServerHandshake(unittest.TestCase):
    def test_the_harness_speaks_mcp_to_the_real_server(self):
        env = dict(os.environ, PYTHONPATH=str(EVAL.parent / "src"))
        client = llm.McpClient([sys.executable, "-m", "namecheck", "serve"], env=env)
        try:
            self.assertEqual([t["name"] for t in client.tools], ["check_domains", "check_name", "tld_info"])
            self.assertIn("unregistered", client.instructions)
            self.assertEqual(client.openai_tools()[0]["function"]["parameters"]["required"], ["domains"])
            self.assertIn("non-empty list", client.call("check_domains", {"domains": []}))  # no network needed
        finally:
            client.close()


if __name__ == "__main__":
    unittest.main()
