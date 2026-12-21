"""Command line: start the server or try a single tool."""

import argparse
import io
import json
import logging
import sys

from . import __version__
from .server import Server, serve
from .tools import REGISTRY


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="mcp-cti-tools",
        description="MCP server (stdio) with small CTI helpers.",
    )
    parser.add_argument("--version", action="version", version="%(prog)s " + __version__)
    parser.add_argument("--list", action="store_true", help="print the tools and exit")
    parser.add_argument(
        "--try",
        dest="try_tool",
        nargs=2,
        metavar=("TOOL", "JSON"),
        help="call one tool without an MCP client, e.g. --try snowflake_to_date '{\"id\": \"...\"}'",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="log to stderr")
    args = parser.parse_args(argv)

    logging.basicConfig(
        stream=sys.stderr,
        level=logging.INFO if args.verbose else logging.WARNING,
        format="%(asctime)s %(levelname)s %(message)s",
    )

    if args.list:
        for t in REGISTRY.values():
            print("%-18s %s" % (t.name, t.description))
        return 0

    if args.try_tool:
        name, raw = args.try_tool
        try:
            arguments = json.loads(raw)
        except ValueError as e:
            print("invalid JSON: %s" % e, file=sys.stderr)
            return 2
        request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": name, "arguments": arguments}}
        response = Server().handle(request)
        if "error" in response:
            print(json.dumps(response["error"], ensure_ascii=False, indent=2), file=sys.stderr)
            return 1
        print(response["result"]["content"][0]["text"])
        return 1 if response["result"]["isError"] else 0

    # Force UTF-8 on stdio whatever the terminal says (Windows mostly).
    stdin = io.TextIOWrapper(sys.stdin.buffer, encoding="utf-8")
    stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", newline="\n")
    try:
        serve(stdin, stdout)
    except KeyboardInterrupt:
        pass
    return 0
