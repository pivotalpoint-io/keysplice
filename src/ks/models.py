# SPDX-License-Identifier: Apache-2.0
"""The model: the official `anthropic` package (Messages API, tool use, a plain loop in session.py), and a scripted stand-in for tests.

Written for the `anthropic` Python package, 1.x, from its documentation:
  - thinking: {"type": "adaptive"} is the only on-mode on claude-sonnet-5-5 and claude-opus-5-5 ("disabled" would be a 400);
  - output_config={"effort": ...} sets the depth; forced tool_choice is not used (a 400 on both models);
  - the whole of response.content is appended to the history unchanged (thinking blocks must come back as they were);
  - stop_reason "refusal" is returned to the caller, which ends the session (no fallback model: the tests name the model they measure);
  - web search and web fetch are the provider's server tools (web_search_20260209, web_fetch_20260209), Anthropic API only.
The Bedrock (AnthropicBedrockMantle) and Vertex (AnthropicVertex) clients are built as the package's documentation shows and are UNTESTED.
"""
import json
from dataclasses import dataclass, field

# USD per million tokens at list price, as listed in November 2026 (prices change: this table is only for the cost estimate in the report). Cache writes are 1.25x input (5 minute cache).
PRICES = {
    "claude-sonnet-5-5": {"in": 2.00, "out": 10.00, "cache_read": 0.10, "cache_write": 2.50},
    "claude-opus-5-5": {"in": 4.00, "out": 20.00, "cache_read": 0.20, "cache_write": 5.00},
}
WEB_SEARCH_USD = 0.01  # $10 per 1,000 searches
FALLBACK_PRICE = PRICES["claude-opus-5-5"]  # an unknown model is priced as the dearer one, so a cap is never under-counted


class ModelError(Exception):
    def __init__(self, kind, message):
        super().__init__(f"{kind}: {message}")
        self.kind = kind
        self.message = message


def cost_usd(model, usage):
    p = PRICES.get(model, FALLBACK_PRICE)
    return (usage.get("input", 0) * p["in"] + usage.get("output", 0) * p["out"] + usage.get("cache_read", 0) * p["cache_read"]
            + usage.get("cache_write", 0) * p["cache_write"]) / 1_000_000 + usage.get("web_search", 0) * WEB_SEARCH_USD


@dataclass
class Reply:
    content: list                 # what to append to the history as the assistant turn (SDK objects, unchanged)
    blocks: list                  # plain dicts: text / thinking / tool_use / server_tool_use / other
    stop_reason: str
    usage: dict
    stop_details: dict = None
    request_id: str = None
    model: str = None


class AnthropicModel:
    is_standin = False

    def __init__(self, model, provider="anthropic", base_url=None, effort="medium", web=True, thinking_display="summarized",
                 region=None, project=None, max_tokens=16000):
        import anthropic
        self.anthropic = anthropic
        self.model = model
        self.provider = provider
        self.effort = effort
        self.max_tokens = max_tokens
        self.thinking_display = thinking_display
        self.web = web and provider == "anthropic"
        if provider == "anthropic":
            self.client = anthropic.Anthropic(base_url=base_url, max_retries=4, timeout=600.0) if base_url else anthropic.Anthropic(max_retries=4, timeout=600.0)
        elif provider == "bedrock":      # UNTESTED
            self.client = anthropic.AnthropicBedrockMantle(aws_region=region)
        elif provider == "vertex":       # UNTESTED
            self.client = anthropic.AnthropicVertex(project_id=project, region=region or "global")
        else:
            raise ValueError(f"unknown provider {provider!r}")

    def version(self):
        return f"anthropic {self.anthropic.__version__}"

    def create(self, system, messages, tools):
        a = self.anthropic
        server_tools = [{"type": "web_search_20260209", "name": "web_search", "max_uses": 8},
                        {"type": "web_fetch_20260209", "name": "web_fetch", "max_uses": 8}] if self.web else []
        kw = dict(model=self.model, max_tokens=self.max_tokens, system=system, messages=messages, tools=[*tools, *server_tools],
                  thinking={"type": "adaptive", "display": self.thinking_display}, output_config={"effort": self.effort})
        if self.provider == "anthropic":
            kw["cache_control"] = {"type": "ephemeral"}
        try:
            r = self.client.messages.create(**kw)
        except a.AuthenticationError as e:
            raise ModelError("authentication", "the API key was refused") from e
        except a.PermissionDeniedError as e:
            raise ModelError("permission", e.message) from e
        except a.NotFoundError as e:
            raise ModelError("not-found", f"model or endpoint not found: {e.message}") from e
        except a.BadRequestError as e:
            raise ModelError("bad-request", e.message) from e
        except a.RateLimitError as e:
            raise ModelError("rate-limit", "still rate limited after the SDK's retries") from e
        except a.APIStatusError as e:
            raise ModelError(f"http-{e.status_code}", e.message) from e
        except a.APIConnectionError as e:
            raise ModelError("connection", "cannot reach the model provider (is the network limit blocking it?)") from e
        blocks = []
        for b in r.content:
            t = b.type
            if t == "text":
                blocks.append({"type": "text", "text": b.text})
            elif t == "tool_use":
                blocks.append({"type": "tool_use", "id": b.id, "name": b.name, "input": b.input})
            elif t == "thinking":
                blocks.append({"type": "thinking", "text": b.thinking})
            elif t == "server_tool_use":
                blocks.append({"type": "server_tool_use", "name": b.name, "input": b.input})
            else:
                blocks.append({"type": t})
        u = r.usage
        sts = getattr(u, "server_tool_use", None)
        usage = {"input": u.input_tokens or 0, "output": u.output_tokens or 0,
                 "cache_read": getattr(u, "cache_read_input_tokens", 0) or 0, "cache_write": getattr(u, "cache_creation_input_tokens", 0) or 0,
                 "web_search": (getattr(sts, "web_search_requests", 0) or 0) if sts else 0}
        sd = getattr(r, "stop_details", None)
        sd = {"category": getattr(sd, "category", None), "explanation": getattr(sd, "explanation", None)} if sd else None
        return Reply(content=r.content, blocks=blocks, stop_reason=r.stop_reason, usage=usage, stop_details=sd,
                     request_id=getattr(r, "_request_id", None), model=r.model)


# ------------------------------------------------------------------------------------------------ the stand-in

@dataclass
class _Block:
    type: str
    id: str = None
    name: str = None
    input: dict = None
    text: str = None

    def model_dump(self):
        return {k: v for k, v in self.__dict__.items() if v is not None}


class ScriptedModel:
    """Replays fixed tool calls. No judgement, no network, the same result every time. Used by tests A1 to A8 and the demo.

    Script file (JSON): {"turns": [[call, call, ...], ...]} where a call is {"tool": name, "input": {...}} or {"say": "text"} or
    {"stop_reason": "refusal"}. After the last turn the stand-in says nothing more (end_turn with no tool call).
    The tool name 'ks_test_probe' (input {"host":..., "port":...}) makes the tool's own user try a connection; only this class can ask for it.
    """
    is_standin = True
    model = "standin"

    def __init__(self, script_path, dump_path=None):
        with open(script_path) as fh:
            self.turns = json.load(fh)["turns"]
        self.i = 0
        self.dump_path = dump_path
        self.calls = 0

    def version(self):
        return "scripted stand-in"

    def create(self, system, messages, tools):
        self.calls += 1
        if self.dump_path:  # exactly what a real model would have been sent, for the A6 leak check
            with open(self.dump_path, "a") as fh:
                fh.write(json.dumps({"call": self.calls, "system": system, "tools": tools, "messages": _plain(messages)}) + "\n")
        turn = self.turns[self.i] if self.i < len(self.turns) else []
        self.i += 1
        content, blocks, stop = [], [], "end_turn"
        for n, c in enumerate(turn):
            if "say" in c:
                content.append(_Block("text", text=c["say"]))
                blocks.append({"type": "text", "text": c["say"]})
            elif "tool" in c:
                tid = f"toolu_standin_{self.calls}_{n}"
                content.append(_Block("tool_use", id=tid, name=c["tool"], input=c.get("input", {})))
                blocks.append({"type": "tool_use", "id": tid, "name": c["tool"], "input": c.get("input", {})})
                stop = "tool_use"
            elif "stop_reason" in c:
                stop = c["stop_reason"]
        sd = {"category": "standin", "explanation": "scripted refusal"} if stop == "refusal" else None
        return Reply(content=content, blocks=blocks, stop_reason=stop, usage={"input": 0, "output": 0, "cache_read": 0, "cache_write": 0, "web_search": 0},
                     stop_details=sd, request_id=f"standin-{self.calls}", model="standin")


def _plain(x):
    if isinstance(x, list):
        return [_plain(i) for i in x]
    if isinstance(x, dict):
        return {k: _plain(v) for k, v in x.items()}
    if hasattr(x, "model_dump"):
        return _plain(x.model_dump())
    return x
