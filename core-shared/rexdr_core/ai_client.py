"""
rexdr_core
ai_client.py - Unified AI provider client

Author  : Rayyan Umair
Date    : 2026-06-29
Updated : 2026-12-13 - Current default models; a custom address now works
          for every provider (a company proxy or gateway), not just Ollama;
          a sixth provider, "openai_compatible", for a company's own model
          endpoint (Azure OpenAI v1, LiteLLM, vLLM, LM Studio and the like);
          OpenAI through its Responses API; the Gemini key travels in a
          header rather than the address; list_models() and last_error for
          the setup wizard's connection test.
Purpose : Single client every engine uses to call the configured AI
          provider - Anthropic, OpenAI, Google Gemini, Groq, Ollama or any
          OpenAI-compatible endpoint. Returns a plain string, or None on
          failure with the reason in last_error - callers decide how to
          surface that to the user.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"The foundation everything else is built on."

--- Part of the REXDR platform. ---
"""

# -- Standard Library --------------------------------------------------------
import logging

# -- Third Party -------------------------------------------------------------
import httpx

# ============================================================================

logger = logging.getLogger(__name__)

# Defaults are a starting point only: the setup wizard's test lists the
# models the key can actually use, so a retired default is caught on day one.
DEFAULT_MODELS = {
    "anthropic":         "claude-sonnet-5-5",
    "openai":            "gpt-6.2-sol",
    "gemini":            "gemini-flash-latest",
    "groq":              "llama-3.3-70b-versatile",
    "ollama":            "llama3.1",
    "openai_compatible": "",
}

PROVIDER_BASE_URLS = {
    "anthropic":         "https://api.anthropic.com/v1",
    "openai":            "https://api.openai.com/v1",
    "gemini":            "https://generativelanguage.googleapis.com/v1beta",
    "groq":              "https://api.groq.com/openai/v1",
    "ollama":            "",
    "openai_compatible": "",
}

PROVIDERS = tuple(DEFAULT_MODELS)
NEEDS_KEY = ("anthropic", "openai", "gemini", "groq")
NEEDS_ADDRESS = ("ollama", "openai_compatible")


class AIClient:
    """
    Calls the configured AI provider with a system prompt and a user
    message. base_url, when given, replaces the provider's public address,
    so traffic can go through a company proxy or gateway.
    """

    def __init__(
        self,
        provider: str | None,
        api_key: str | None,
        model: str | None = None,
        base_url: str | None = None,
        timeout: float = 30.0,
    ) -> None:
        self.provider = (provider or "").lower().strip()
        self.api_key = api_key or None
        self.model = model or DEFAULT_MODELS.get(self.provider) or None
        self.base_url = (base_url or PROVIDER_BASE_URLS.get(self.provider) or "").rstrip("/")
        self.timeout = timeout
        self.last_error: str | None = None

    def is_configured(self) -> bool:
        if self.provider not in PROVIDERS:
            return False
        if self.provider in NEEDS_ADDRESS:
            return bool(self.base_url) and (self.provider != "openai_compatible" or bool(self.model))
        return bool(self.api_key)

    # -------------------------------------------------------------------------
    # Asking
    # -------------------------------------------------------------------------

    async def ask(self, system_prompt: str, user_message: str) -> str | None:
        """Send a prompt. Returns the answer text, or None (reason in last_error)."""
        self.last_error = None
        if not self.is_configured():
            self.last_error = "AI is not configured."
            logger.warning("AI client not configured - provider=%s", self.provider)
            return None
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                if self.provider == "anthropic":
                    return await self._anthropic(client, system_prompt, user_message)
                if self.provider == "openai":
                    return await self._openai_responses(client, system_prompt, user_message)
                if self.provider == "gemini":
                    return await self._gemini(client, system_prompt, user_message)
                if self.provider == "ollama":
                    return await self._ollama(client, system_prompt, user_message)
                return await self._chat_completions(client, system_prompt, user_message)
        except httpx.HTTPStatusError as e:
            self.last_error = _explain(e.response)
        except httpx.HTTPError as e:
            self.last_error = f"Could not reach {self.base_url or self.provider} ({type(e).__name__})."
        except (KeyError, IndexError, TypeError, ValueError):
            self.last_error = "The provider answered in a shape REXDR does not recognise."
        logger.error("AI call failed - provider=%s error=%s", self.provider, self.last_error)
        return None

    async def list_models(self) -> list[str] | None:
        """The model names this key can use, or None when the provider will not say."""
        headers = self._headers()
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                if self.provider == "ollama":
                    r = await client.get(f"{self.base_url}/api/tags")
                    r.raise_for_status()
                    return sorted(m["name"] for m in r.json().get("models", []))
                if self.provider == "gemini":
                    r = await client.get(f"{self.base_url}/models", headers=headers, params={"pageSize": 200})
                    r.raise_for_status()
                    return sorted(m["name"].removeprefix("models/") for m in r.json().get("models", [])
                                  if "generateContent" in m.get("supportedGenerationMethods", []))
                r = await client.get(f"{self.base_url}/models", headers=headers, params={"limit": 200})
                r.raise_for_status()
                return sorted(m["id"] for m in r.json().get("data", []))
        except (httpx.HTTPError, KeyError, TypeError, ValueError):
            return None

    # -------------------------------------------------------------------------
    # Provider shapes
    # -------------------------------------------------------------------------

    def _headers(self) -> dict[str, str]:
        if self.provider == "anthropic":
            return {"x-api-key": self.api_key or "", "anthropic-version": "2023-06-01"}
        if self.provider == "gemini":
            return {"x-goog-api-key": self.api_key or ""}
        if not self.api_key:
            return {}
        # Azure OpenAI reads api-key; everything else reads the bearer token.
        extra = {"api-key": self.api_key} if self.provider == "openai_compatible" else {}
        return {"Authorization": f"Bearer {self.api_key}", **extra}

    async def _anthropic(self, client: httpx.AsyncClient, system: str, user: str) -> str:
        r = await client.post(f"{self.base_url}/messages", headers=self._headers(), json={
            "model": self.model, "max_tokens": 1024, "system": system,
            "messages": [{"role": "user", "content": user}]})
        r.raise_for_status()
        return "".join(b.get("text", "") for b in r.json()["content"] if b.get("type") == "text")

    async def _openai_responses(self, client: httpx.AsyncClient, system: str, user: str) -> str:
        r = await client.post(f"{self.base_url}/responses", headers=self._headers(), json={
            "model": self.model, "instructions": system, "input": user})
        r.raise_for_status()
        data = r.json()
        if data.get("output_text"):
            return data["output_text"]
        return "".join(part.get("text", "") for item in data["output"] if item.get("type") == "message"
                       for part in item.get("content", []) if part.get("type") == "output_text")

    async def _chat_completions(self, client: httpx.AsyncClient, system: str, user: str) -> str:
        r = await client.post(f"{self.base_url}/chat/completions", headers=self._headers(), json={
            "model": self.model, "temperature": 0.3,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]})
        r.raise_for_status()
        return r.json()["choices"][0]["message"]["content"]

    async def _gemini(self, client: httpx.AsyncClient, system: str, user: str) -> str:
        r = await client.post(f"{self.base_url}/models/{self.model}:generateContent", headers=self._headers(), json={
            "systemInstruction": {"parts": [{"text": system}]},
            "contents": [{"role": "user", "parts": [{"text": user}]}]})
        r.raise_for_status()
        return "".join(p.get("text", "") for p in r.json()["candidates"][0]["content"]["parts"])

    async def _ollama(self, client: httpx.AsyncClient, system: str, user: str) -> str:
        r = await client.post(f"{self.base_url}/api/chat", json={
            "model": self.model, "stream": False,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]})
        r.raise_for_status()
        return r.json()["message"]["content"]


def _explain(response: httpx.Response) -> str:
    """A person-readable reason for a provider's error answer."""
    code = response.status_code
    try:
        body = response.json()
        detail = (body.get("error") or {}).get("message") if isinstance(body.get("error"), dict) else body.get("error")
        detail = detail or body.get("message") or body.get("detail")
    except ValueError:
        detail = None
    hint = {401: "The key was refused.", 403: "The key is not allowed to use this model.",
            404: "The model or address was not found.", 429: "The provider is rate-limiting this key."}.get(code)
    text = f"HTTP {code}. {hint or ''} {str(detail)[:200] if detail else ''}".strip()
    return " ".join(text.split())
