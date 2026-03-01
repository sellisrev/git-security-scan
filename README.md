# git-security-scan

Zero-dependency secret detection and cybersecurity scanner for git repositories. Pure bash + grep — no external tools required.

## What it does

Runs automatically on every `git commit` (via pre-commit hook) and optionally before `npm pack`/`npm publish`. Four-phase scan:

1. **Dangerous filenames** — blocks `.env`, `.claude.json`, `id_rsa`, `*.pem`, `*.key`, `*.pfx`, `*.tfvars`, etc.
2. **Secret patterns** — 25+ regex patterns for API keys (AWS, GitHub, Stripe, OpenAI, Anthropic, Slack, etc.), private key headers, database connection strings, password/token assignments
3. **Cybersecurity checks** — `eval()`, `innerHTML`, `document.write`, SQL injection patterns, shell injection, disabled TLS, weak crypto, insecure HTTP, disabled CORS, debug mode
4. **High-entropy strings** — warns on suspiciously long hex/base64 strings in code

Secrets **block** the commit. Security issues produce **warnings** but allow the commit.

## Quick install

```bash
git clone https://github.com/sellisrev/git-security-scan.git
cd your-project
bash /path/to/git-security-scan/install.sh .
```

Or manually:

```bash
# Copy the scanner
mkdir -p scripts
cp /path/to/git-security-scan/scripts/scan-secrets.sh scripts/
chmod +x scripts/scan-secrets.sh

# Install the pre-commit hook
cp /path/to/git-security-scan/hooks/pre-commit .git/hooks/pre-commit
chmod +x .git/hooks/pre-commit
```

## Usage

```bash
# Scan staged files (what the pre-commit hook does)
bash scripts/scan-secrets.sh --staged

# Scan all tracked files (good for CI or pre-pack)
bash scripts/scan-secrets.sh --all

# Scan specific files
bash scripts/scan-secrets.sh --files src/config.js lib/auth.ts
```

## npm integration

Add to your `package.json`:

```json
{
  "scripts": {
    "prepack": "bash scripts/scan-secrets.sh --all",
    "prepublishOnly": "bash scripts/scan-secrets.sh --all",
    "security:scan": "bash scripts/scan-secrets.sh --all"
  }
}
```

## .gitignore template

A comprehensive `.gitignore` template is included at `gitignore.template`. Copy it to your project:

```bash
cp /path/to/git-security-scan/gitignore.template .gitignore
```

## Detected secret types

| Category | Examples |
|----------|---------|
| Cloud providers | AWS `AKIA...`, Google `AIza...`, Azure `AccountKey=...` |
| AI/ML | Anthropic `sk-ant-...`, OpenAI `sk-...`, Gamma `sk-gamma-...` |
| Code hosting | GitHub `ghp_`, `gho_`, `ghu_`, `github_pat_`, GitLab `glpat-` |
| Payment | Stripe `sk_live_`, `pk_live_` |
| Communication | Slack `xox...`, Discord webhooks, Twilio `SK...`, SendGrid `SG.` |
| Package registries | npm `npm_`, PyPI `pypi-` |
| Private keys | RSA, DSA, EC, OpenSSH, PGP key headers |
| Connection strings | `mongodb://`, `postgres://`, `mysql://`, `redis://`, JDBC |
| Generic | Password/secret/token assignments, Authorization headers |

## Requirements

- Bash 4+ (Git Bash on Windows works)
- grep with `-E` (extended regex) support
- git

## License

MIT
