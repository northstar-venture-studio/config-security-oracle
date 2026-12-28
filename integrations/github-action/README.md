# GitHub Action

Audits configuration files in a pull request with Config Security Oracle.

```yaml
- uses: actions/checkout@v4
- uses: northstar-venture-studio/config-security-oracle/integrations/github-action@main
  with:
    paths: ".env Dockerfile mcp.json"
```

`audit_config` uses the hosted free tier (10/day/IP). A `BLOCK` verdict fails the job. Receipts can be checked with [`verify-receipt.mjs`](verify-receipt.mjs).
