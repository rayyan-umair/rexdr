"""
rexdr - Test Suite
test_ai_client.py - The AI client speaks each provider's language

Author  : Rayyan Umair
Date    : 2026-12-13
Purpose : Each provider gets the request shape, address and credentials it
          expects, a custom address replaces the public one (company proxy),
          the Gemini key never appears in an address, failures come back as
          a readable reason, and list_models() reads each provider's list.
          No network: every call is answered by an httpx mock transport.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import asyncio
import json

# -- Third Party -------------------------------------------------------------
import httpx
import pytest

# -- Internal ----------------------------------------------------------------
from rexdr_core import ai_client
from rexdr_core.ai_client import AIClient

ANSWERS = {
    "/v1/messages": {"content": [{"type": "text", "text": "OK"}]},
    "/v1/responses": {"output": [{"type": "message", "content": [{"type": "output_text", "text": "OK"}]}]},
    "/chat/completions": {"choices": [{"message": {"content": "OK"}}]},
    ":generateContent": {"candidates": [{"content": {"parts": [{"text": "OK"}]}}]},
    "/api/chat": {"message": {"content": "OK"}},
    "/api/tags": {"models": [{"name": "llama3.1:latest"}, {"name": "qwen3:8b"}]},
    "/models": {"data": [{"id": "model-b"}, {"id": "model-a"}],
                "models": [{"name": "models/gemini-flash-latest", "supportedGenerationMethods": ["generateContent"]},
                           {"name": "models/embedding-001", "supportedGenerationMethods": ["embedContent"]}]},
}


@pytest.fixture
def seen(monkeypatch):
    """Answer every request from ANSWERS and record what was sent."""
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        if "fail" in request.url.host:
            return httpx.Response(401, json={"error": {"message": "invalid x-api-key"}})
        for suffix, body in ANSWERS.items():
            if request.url.path.endswith(suffix):
                return httpx.Response(200, json=body)
        return httpx.Response(404, json={"error": "no route"})

    real = httpx.AsyncClient
    monkeypatch.setattr(ai_client.httpx, "AsyncClient",
                        lambda **kw: real(transport=httpx.MockTransport(handler), **kw))
    return calls


def ask(client):
    return asyncio.run(client.ask("system", "question"))


@pytest.mark.parametrize("provider,url,auth", [
    ("anthropic", "https://api.anthropic.com/v1/messages", ("x-api-key", "k")),
    ("openai", "https://api.openai.com/v1/responses", ("authorization", "Bearer k")),
    ("groq", "https://api.groq.com/openai/v1/chat/completions", ("authorization", "Bearer k")),
    ("gemini", "https://generativelanguage.googleapis.com/v1beta/models/gemini-flash-latest:generateContent",
     ("x-goog-api-key", "k")),
])
def test_each_cloud_provider_gets_its_own_shape(seen, provider, url, auth):
    assert ask(AIClient(provider, "k")) == "OK"
    request = seen[-1]
    assert str(request.url) == url                       # no key in the address, ever
    assert request.headers[auth[0]] == auth[1]
    assert json.loads(request.content)["model"] if provider != "gemini" else True


def test_custom_address_routes_through_a_company_proxy(seen):
    assert ask(AIClient("anthropic", "k", base_url="https://llm-proxy.corp.example/anthropic/v1/")) == "OK"
    assert str(seen[-1].url) == "https://llm-proxy.corp.example/anthropic/v1/messages"


def test_own_endpoint_and_ollama(seen):
    own = AIClient("openai_compatible", "k", model="corp-llm", base_url="https://ai.corp.example/openai/v1")
    assert ask(own) == "OK"
    assert str(seen[-1].url) == "https://ai.corp.example/openai/v1/chat/completions"
    assert seen[-1].headers["api-key"] == "k"            # Azure OpenAI reads this header
    assert not AIClient("openai_compatible", "k", base_url="https://x").is_configured()   # needs a model

    local = AIClient("ollama", None, base_url="http://ollama.internal:11434")
    assert local.is_configured() and ask(local) == "OK"
    assert asyncio.run(local.list_models()) == ["llama3.1:latest", "qwen3:8b"]


def test_failures_explain_themselves(seen):
    client = AIClient("anthropic", "bad", base_url="https://fail.example/v1")
    assert ask(client) is None
    assert client.last_error.startswith("HTTP 401. The key was refused.") and "invalid x-api-key" in client.last_error
    assert ask(AIClient("anthropic", None)) is None


def test_model_lists(seen):
    assert asyncio.run(AIClient("openai", "k").list_models()) == ["model-a", "model-b"]
    assert asyncio.run(AIClient("gemini", "k").list_models()) == ["gemini-flash-latest"]   # chat models only
