#!/usr/bin/env bash
# =============================================================================
# install.sh - Install git-security-scan hooks into a target repository
# =============================================================================
# Usage:
#   ./install.sh              Install into the current git repo
#   ./install.sh /path/to/repo Install into a specific git repo
# =============================================================================

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
NC='\033[0m'
BOLD='\033[1m'

TARGET="${1:-.}"

# Resolve to absolute path
TARGET=$(cd "$TARGET" && pwd)

# Verify it's a git repo
if [ ! -d "$TARGET/.git" ]; then
  echo -e "${RED}ERROR:${NC} $TARGET is not a git repository."
  echo "Run 'git init' first, or provide a path to an existing repo."
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo -e "${BOLD}Installing git-security-scan into:${NC} $TARGET"
echo ""

# 1. Copy scanner script
mkdir -p "$TARGET/scripts"
cp "$SCRIPT_DIR/scripts/scan-secrets.sh" "$TARGET/scripts/scan-secrets.sh"
chmod +x "$TARGET/scripts/scan-secrets.sh"
echo -e "  ${GREEN}[OK]${NC} scripts/scan-secrets.sh"

# 2. Install pre-commit hook
cat > "$TARGET/.git/hooks/pre-commit" << 'HOOK'
#!/usr/bin/env bash
REPO_ROOT=$(git rev-parse --show-toplevel 2>/dev/null)
if [ -z "$REPO_ROOT" ]; then
  echo "ERROR: Cannot determine repository root."
  exit 1
fi
SCANNER="${REPO_ROOT}/scripts/scan-secrets.sh"
if [ ! -f "$SCANNER" ]; then
  echo "WARNING: Secret scanner not found at ${SCANNER}"
  echo "Skipping security scan. Please restore scripts/scan-secrets.sh"
  exit 0
fi
STAGED_FILES=$(git diff --cached --name-only --diff-filter=ACMR)
if [ -z "$STAGED_FILES" ]; then
  exit 0
fi
exec bash "$SCANNER" --staged
HOOK
chmod +x "$TARGET/.git/hooks/pre-commit"
echo -e "  ${GREEN}[OK]${NC} .git/hooks/pre-commit"

# 3. Add .gitattributes for shell script line endings (if not present)
if [ ! -f "$TARGET/.gitattributes" ]; then
  cat > "$TARGET/.gitattributes" << 'ATTRS'
*.sh text eol=lf
*.bash text eol=lf
pre-commit text eol=lf
ATTRS
  echo -e "  ${GREEN}[OK]${NC} .gitattributes (created)"
else
  if ! grep -q '*.sh text eol=lf' "$TARGET/.gitattributes" 2>/dev/null; then
    echo "" >> "$TARGET/.gitattributes"
    echo "*.sh text eol=lf" >> "$TARGET/.gitattributes"
    echo "*.bash text eol=lf" >> "$TARGET/.gitattributes"
    echo "pre-commit text eol=lf" >> "$TARGET/.gitattributes"
    echo -e "  ${GREEN}[OK]${NC} .gitattributes (updated)"
  else
    echo -e "  ${GREEN}[OK]${NC} .gitattributes (already configured)"
  fi
fi

# 4. Add npm security scripts if package.json exists
if [ -f "$TARGET/package.json" ]; then
  echo ""
  echo "  Detected package.json. To add prepack/prepublish security scans, add:"
  echo '    "prepack": "bash scripts/scan-secrets.sh --all"'
  echo '    "prepublishOnly": "bash scripts/scan-secrets.sh --all"'
  echo "  to the \"scripts\" section of your package.json."
fi

echo ""
echo -e "${GREEN}${BOLD}Installation complete.${NC}"
echo ""
echo "What's active:"
echo "  - Pre-commit hook scans staged files for secrets and security issues"
echo "  - Run 'bash scripts/scan-secrets.sh --all' to scan all tracked files manually"
echo ""
