# mcp-cti-tools

I kept rewriting these CTI helpers in scratch scripts, so I put them in a
small MCP (Model Context Protocol) server. It uses JSON-RPC 2.0 over stdio.

No dependencies. The protocol is implemented by hand with the standard
library (`initialize`, `tools/list`, `tools/call`, `ping`, protocol version
`2025-06-18`, older `2025-03-26` and `2024-11-05` are accepted too).

## Tools

| Tool | What it does | Network |
|---|---|---|
| `extract_iocs` | IPv4, domains, URLs, MD5/SHA1/SHA256, CVEs and BTC addresses from free text. Refangs the input (`hxxp`, `[.]`, `[dot]`) and can defang the output. BTC addresses are checked against their checksum. | no |
| `snowflake_to_date` | X/Twitter or Discord snowflake ID to UTC creation time, plus the internal fields (worker, sequence...). | no |
| `phia_probability` | Percentage to PHIA yardstick term and back. English by default, Spanish labels with `"lang": "es"`. Warns when a value falls in one of the gaps between bands. | no |
| `check_checkhost` | Fetches `check-host.net/check-result/<id>` and summarises OK / fail / pending per country. Works with ping, http, tcp and dns checks. | check-host.net only |

Each tool publishes a JSON Schema for its input, and the server checks the
arguments against it before running anything.

## Install

```bash
git clone https://github.com/IntelIberia/mcp-cti-tools
cd mcp-cti-tools
pip install .            # or: pip install ".[tls]" to pull certifi
```

On macOS with the python.org build, if HTTPS to check-host.net fails with a
certificate error, install `certifi` (the code uses it when it is there) or
run `Install Certificates.command`. TLS verification is never turned off.

## Registering it in a client

Most MCP clients read a JSON file with a `command` and its `args`. Something
like this (the exact file name and location depend on the client):

```json
{
  "mcpServers": {
    "cti-tools": {
      "command": "mcp-cti-tools",
      "args": []
    }
  }
}
```

If you did not install it, point to the module instead:

```json
{
  "mcpServers": {
    "cti-tools": {
      "command": "python3",
      "args": ["-m", "mcp_cti_tools"],
      "cwd": "/path/to/mcp-cti-tools"
    }
  }
}
```

Add `"-v"` to `args` to get logs on stderr. stdout is reserved for the
protocol.

## Trying it without a client

```bash
$ mcp-cti-tools --list
extract_iocs       Pull IPs, domains, URLs, hashes (MD5/SHA1/SHA256), CVEs and BTC addresses out of a text. Undoes defanging (hxxp, [.]) and can return defanged output.
snowflake_to_date  Convert an X/Twitter or Discord snowflake ID into the UTC time it was created.
phia_probability   Map a percentage to its PHIA yardstick term, or a term to its range. English by default, Spanish with lang='es'.
check_checkhost    Fetch the result of a check-host.net check and summarise it per country (OK / fail).
```

```bash
$ mcp-cti-tools --try extract_iocs '{"text": "Loader pulled from hxxp://cdn-update[.]top/x.bin, C2 91.92.240[.]17. Exploits CVE-2024-21887.", "defang_output": true}'
{
  "urls": [
    "hxxp[://]cdn-update[.]top/x.bin"
  ],
  "ipv4": [
    "91[.]92[.]240[.]17"
  ],
  "domains": [
    "cdn-update[.]top"
  ],
  "md5": [],
  "sha1": [],
  "sha256": [],
  "cves": [
    "CVE-2024-21887"
  ],
  "btc": [],
  "total": 4
}
```

```bash
$ mcp-cti-tools --try phia_probability '{"percent": 78}'
{
  "term": "highly likely",
  "term_en": "highly likely",
  "term_es": "muy probable",
  "range": "80-90 %",
  "min": 80,
  "max": 90,
  "percent": 78.0,
  "in_gap": true,
  "candidates": [
    "likely",
    "highly likely"
  ],
  "warning": "78 % falls between two bands. The yardstick leaves that gap on purpose; check whether the estimate is really that precise."
}
```

Or talk raw JSON-RPC to it:

```bash
$ python3 -m mcp_cti_tools < examples/session.jsonl
```

This returns three lines: the initialization result, the tool list and the
extraction result. Each line is a complete JSON message; the initialized
notification gets no reply.

A tool that fails (bad check-host ID, unknown PHIA term) answers with
`isError: true` and the message, so the model can see what went wrong.
Unknown tools or arguments that do not match the schema get a JSON-RPC
`-32602` error.

## Tests

```bash
python3 -m unittest discover -s tests
```

The check-host tests mock HTTP. No tests use the network.

## Limitations

- Only tools. No resources, prompts, sampling or HTTP transport.
- The domain regex skips common file extensions (`.exe`, `.pdf`, `.py`,
  `.bin`...). That means real `.py` (Paraguay) domains are missed; I'd rather
  miss those than flood the output with file names.
- No IPv6 or email extraction yet.
- Version strings like `1.2.3.4` come out as IPs. The regex can't tell.
- The argument check is a small subset of JSON Schema, enough for the
  schemas in this package and nothing else.
- check-host.net results expire after a while; old IDs return nothing.

## License

MIT, see [LICENSE](LICENSE).
