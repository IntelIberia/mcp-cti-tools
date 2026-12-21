"""MCP server over stdio. JSON-RPC 2.0 done by hand, stdlib only.

One message per line on stdin, one response per line on stdout. Logging
goes to stderr: anything extra on stdout breaks the client.
"""

import json
import logging
import sys

from . import __version__
from .tools import REGISTRY, check_arguments

PROTOCOL_VERSION = "2025-06-18"
SUPPORTED_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")

# JSON-RPC 2.0 error codes
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603

log = logging.getLogger("mcp_cti_tools")


class RPCError(Exception):
    def __init__(self, code, message, data=None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.data = data


def _error(id_, code, message, data=None):
    err = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": id_, "error": err}


class Server:
    """Dispatches JSON-RPC messages. Knows nothing about stdio, see serve()."""

    def __init__(self, registry=None):
        self.registry = registry if registry is not None else REGISTRY
        self.initialized = False
        self.client_info = None
        self.methods = {
            "initialize": self._initialize,
            "ping": lambda params: {},
            "tools/list": self._tools_list,
            "tools/call": self._tools_call,
        }

    # --- MCP methods -------------------------------------------------------

    def _initialize(self, params):
        requested = params.get("protocolVersion")
        info = params.get("clientInfo")
        if (not isinstance(requested, str) or not isinstance(params.get("capabilities"), dict) or
                not isinstance(info, dict) or not isinstance(info.get("name"), str) or
                not isinstance(info.get("version"), str)):
            raise RPCError(INVALID_PARAMS, "initialize requires protocolVersion, capabilities and clientInfo")
        version = requested if requested in SUPPORTED_VERSIONS else PROTOCOL_VERSION
        self.client_info = params.get("clientInfo")
        log.info("initialize from %s (asks %s, using %s)", self.client_info, requested, version)
        return {
            "protocolVersion": version,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "mcp-cti-tools", "title": "CTI helpers", "version": __version__},
            "instructions": (
                "Local helpers for CTI work. extract_iocs, snowflake_to_date and "
                "phia_probability never touch the network; check_checkhost queries check-host.net."
            ),
        }

    def _tools_list(self, params):
        return {
            "tools": [
                {"name": t.name, "title": t.title, "description": t.description, "inputSchema": t.schema}
                for t in self.registry.values()
            ]
        }

    def _tools_call(self, params):
        name = params.get("name")
        if not isinstance(name, str) or name not in self.registry:
            raise RPCError(INVALID_PARAMS, "unknown tool: %s" % name)
        tool = self.registry[name]
        args = params.get("arguments", {})
        errors = check_arguments(args, tool.schema)
        if errors:
            raise RPCError(INVALID_PARAMS, "invalid arguments", {"errors": errors})
        try:
            result = tool.func(args)
        except Exception as e:  # a tool failure goes back to the model, the session keeps going
            log.warning("%s failed: %s", name, e)
            return {"content": [{"type": "text", "text": "Error: %s" % e}], "isError": True}
        return {
            "content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False, indent=2)}],
            "structuredContent": result,
            "isError": False,
        }

    # --- dispatch ----------------------------------------------------------

    def handle(self, message):
        """Handle an already decoded message. Returns the response or None."""
        if isinstance(message, list):
            # Batching was removed in the 2025-06-18 revision.
            return _error(None, INVALID_REQUEST, "batches are not supported")
        if not isinstance(message, dict):
            return _error(None, INVALID_REQUEST, "not a JSON-RPC 2.0 message")
        id_ = message.get("id")
        if "id" in message and (isinstance(id_, bool) or not isinstance(id_, (str, int))):
            return _error(None, INVALID_REQUEST, "'id' must be a string or integer")
        if message.get("jsonrpc") != "2.0":
            return _error(id_, INVALID_REQUEST, 'missing "jsonrpc": "2.0"')
        method = message.get("method")
        if "method" not in message and "id" in message and (("result" in message) != ("error" in message)):
            # Ignore unsolicited responses; this server makes no client requests.
            return None
        if not isinstance(method, str):
            return _error(id_, INVALID_REQUEST, "'method' must be a string")
        params = message.get("params", {})
        if "id" not in message:
            if not isinstance(params, dict):
                return None
            if method == "notifications/initialized":
                self.initialized = True
            elif method == "notifications/cancelled":
                log.info("cancel received: %s", message.get("params"))
            return None

        func = self.methods.get(method)
        if func is None:
            return _error(id_, METHOD_NOT_FOUND, "method not supported: %s" % method)
        if not isinstance(params, dict):
            return _error(id_, INVALID_PARAMS, "'params' must be an object")
        try:
            result = func(params)
        except RPCError as e:
            return _error(id_, e.code, e.message, e.data)
        except Exception as e:
            log.exception("internal error in %s", method)
            return _error(id_, INTERNAL_ERROR, "internal error: %s" % e)
        return {"jsonrpc": "2.0", "id": id_, "result": result}

    def handle_line(self, line):
        """Decode one line and return the serialized response (or None)."""
        line = line.strip()
        if not line:
            return None
        try:
            message = json.loads(line, parse_constant=_reject_constant)
        except ValueError as e:
            return json.dumps(_error(None, PARSE_ERROR, "invalid JSON: %s" % e))
        response = self.handle(message)
        if response is None:
            return None
        return json.dumps(response, ensure_ascii=False)


def _reject_constant(value):
    raise ValueError("not a JSON number: %s" % value)


def serve(stdin=None, stdout=None, server=None):
    """Main loop: read until EOF."""
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    server = server or Server()
    for line in stdin:
        response = server.handle_line(line)
        if response is not None:
            stdout.write(response + "\n")
            stdout.flush()
