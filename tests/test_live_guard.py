import ast
import http.client
import threading

from live_guard import Handler, ThreadingHTTPServer, HOST, URL, analyze


def test_incomplete_and_recovery():
    assert analyze("print(")["pending"] == 1
    assert analyze("print(1)") == {"items": []}


def test_key_fix_preserves_future_and_unicode():
    source = '"""Example"""\nfrom __future__ import annotations\nπ = OpenAI(api_key="demo-key-only")'
    updated = analyze(source)["items"][0]["patch"]["code"]
    compile(updated, "<test>", "exec")
    assert 'os.environ["OPENAI_API_KEY"]' in updated
    assert not analyze(updated)["items"]


def test_flow_and_limit():
    source = """import anthropic
question = input()
prompt = f'Summarize {question}'
messages = [dict(role='user', content=prompt)]
client.messages.create(model='demo', messages=messages)
"""
    items = analyze(source)["items"]
    assert next(item["flow"] for item in items if item["rule"] == "FLOW") == [2, 3, 4, 5]
    assert any("2 → 3 → 4 → 5" in item["detail"] for item in items)
    updated = next(item["patch"]["code"] for item in items if item["patch"])
    ast.parse(updated)
    assert "max_tokens=512" in updated
    assert not any(item["patch"] for item in analyze(updated)["items"])
    clean = source.replace("prompt = f'Summarize {question}'", "prompt = 'fixed'")
    assert not any(item["severity"] == "REVIEW" for item in analyze(clean)["items"])


def test_chat_limit_fix_clears_only_budget_finding():
    source = """import openai
question = input()
client.chat.completions.create(model='example', messages=[dict(content=question)])
"""
    findings = analyze(source)["items"]
    budget = next(item for item in findings if item["rule"] == "LLM-SEC-009")
    fixed = budget["patch"]["code"]
    assert "max_completion_tokens=512" in fixed
    remaining = {item["rule"] for item in analyze(fixed)["items"]}
    assert "LLM-SEC-009" not in remaining
    assert "FLOW" in remaining


def test_local_origin_and_no_cache():
    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            for origin, expected in [(URL, 200), ("https://example.org", 403)]:
                connection = http.client.HTTPConnection(*server.server_address, timeout=3)
                connection.request("POST", "/check", b"pass",
                                   {"Host": HOST, "Origin": origin, "X-Guard": "1"})
                response = connection.getresponse()
                assert response.status == expected
                if expected == 200:
                    assert response.getheader("Cache-Control") == "no-store"
                connection.close()
        finally:
            server.shutdown()
            thread.join()


def test_rejected_posts_never_reach_analyzer(monkeypatch):
    calls = []
    monkeypatch.setattr("live_guard.analyze", calls.append)
    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            cases = [(URL, [("Content-Length", "262145")], 413),
                     (URL, [("Content-Length", "0")] * 2, 400),
                     (URL, [("Transfer-Encoding", "chunked")], 400),
                     (URL, [("Content-Length", "-1")], 400)]
            cases.extend([("https://example.org", [("Content-Length", "4")], 403)] * 12)
            for origin, headers, expected in cases:
                conn = http.client.HTTPConnection(*server.server_address, timeout=3)
                try:
                    conn.putrequest("POST", "/check", skip_host=True)
                    for name, value in [("Host", HOST), ("Origin", origin), ("X-Guard", "1"), *headers]:
                        conn.putheader(name, value)
                    conn.endheaders(b"pass")
                    response = conn.getresponse()
                    assert response.status == expected
                    assert response.read()
                finally:
                    conn.close()
        finally:
            server.shutdown()
            thread.join()
    assert not calls
