import ast
import sqlite3

import pytest

from llm_sast.live import analyze


@pytest.mark.parametrize("value", ["'{name}'", "{str(name)}"])
def test_sql_fix_binds_one_value(value):
    source = f'import sqlite3\ncursor.execute(f"SELECT name FROM users WHERE name = {value}")'
    finding = analyze(source)["items"][0]
    assert finding["rule"] == "SQL-001"
    fixed = finding["patch"]["code"]
    assert not analyze(fixed)["items"]
    call = ast.parse(fixed).body[1].value
    assert ast.literal_eval(call.args[0]) == "SELECT name FROM users WHERE name = ?"
    assert isinstance(call.args[1], ast.Tuple)
    with sqlite3.connect(":memory:") as db:
        db.execute("CREATE TABLE users(name TEXT)")
        db.execute("INSERT INTO users VALUES (?)", ("O'Neil",))
        assert db.execute(call.args[0].value, ("O'Neil",)).fetchone() == ("O'Neil",)


def test_dynamic_identifier_requires_review():
    source = 'import sqlite3\ncursor.execute(f"SELECT name FROM {table}")'
    assert analyze(source)["items"][0]["patch"] is None


def test_agent_input_across_context_manager():
    source = """import streamlit as ui
from langchain.agents import AgentExecutor
if question := ui.chat_input():
    bot = AgentExecutor.from_agent_and_tools(agent=agent, tools=tools)
    with ui.container():
        message = question
        result = bot.invoke(message)
"""
    assert analyze(source)["items"][0]["flow"] == [3, 6, 7]
    assert not analyze(source.replace("message = question", "message = 'fixed'"))["items"]
