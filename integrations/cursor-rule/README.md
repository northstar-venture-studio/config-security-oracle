# Cursor rule

Copy [`cfgsec.mdc`](cfgsec.mdc) into `.cursor/rules/` and add the MCP server from [`mcp.snippet.json`](mcp.snippet.json).

The rule tells Cursor to call Config Security Oracle before committing or deploying configuration files, and to treat `BLOCK` as a stop.
