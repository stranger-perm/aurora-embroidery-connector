# Optional Model Context Protocol (MCP) integration

Install the optional dependency into a virtual environment: `python -m pip install "mcp>=1.12,<2"`. Start standalone.py separately. Configure an MCP client using the Python executable from that environment and the absolute path to mcp_server.py. For Codex, add to config.toml:

```toml
[mcp_servers.aurora]
command = "python"
args = ["/absolute/path/to/aurora-embroidery-connector/mcp_server.py"]
```

On Windows use the absolute Python and script paths with TOML escaping or forward slashes. AURORA_STATE_DIR and AURORA_API_PORT optionally select the same local state directory and port as standalone.py. No remote server or smartphone is required. The tools support status, settings, stage, job, guarded calibration and upload. MCP tools never start sewing. Explicit operator confirmations and the server's --enable-motion flag are both required for motion. This optional wrapper is new; hardware validation still required.
