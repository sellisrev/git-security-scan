#!/usr/bin/env bash
# =============================================================================
# scan-secrets.sh - Secret detection and cybersecurity scanner
# =============================================================================
# Usage:
#   ./scripts/scan-secrets.sh --staged       Scan staged files (pre-commit)
#   ./scripts/scan-secrets.sh --all          Scan all tracked files (prepack)
#   ./scripts/scan-secrets.sh --files f1 f2  Scan specific files
# =============================================================================

set -euo pipefail

RED='\033[0;31m'
YELLOW='\033[1;33m'
GREEN='\033[0;32m'
NC='\033[0m'
BOLD='\033[1m'

FOUND_SECRETS=0
FOUND_SECURITY=0
WARNINGS=0

# -------------------------------------------------------------------------
# Secret patterns: "LABEL:::REGEX"
# -------------------------------------------------------------------------
SECRET_PATTERNS=(
  # Cloud provider keys
  "AWS Access Key ID:::AKIA[0-9A-Z]{16}"
  "AWS Secret Key Assignment:::aws.{0,20}secret.{0,10}[=:]"
  "Google API Key:::AIza[0-9A-Za-z_-]{35}"
  "Azure Storage Key:::AccountKey=[a-zA-Z0-9+/=]{44,}"

  # AI/ML provider keys
  "Anthropic API Key:::sk-ant-api0[0-9]-[a-zA-Z0-9]{10,}"
  "OpenAI API Key:::sk-[a-zA-Z0-9]{20,}"
  "Gamma API Key:::sk-gamma-[a-zA-Z0-9]{20,}"

  # Code hosting tokens
  "GitHub PAT:::ghp_[a-zA-Z0-9]{36}"
  "GitHub OAuth Token:::gho_[a-zA-Z0-9]{36}"
  "GitHub User Token:::ghu_[a-zA-Z0-9]{36}"
  "GitHub App Refresh Token:::ghr_[a-zA-Z0-9]{36}"
  "GitHub Fine-Grained Token:::github_pat_[a-zA-Z0-9_]{22,}"
  "GitLab Token:::glpat-[a-zA-Z0-9_-]{20,}"

  # Payment providers
  "Stripe Secret Key:::sk_live_[0-9a-zA-Z]{24,}"
  "Stripe Publishable Key:::pk_live_[0-9a-zA-Z]{24,}"

  # Communication platforms
  "Slack Token:::xox[bpors]-[0-9a-zA-Z-]{10,}"
  "Slack Webhook:::hooks\.slack\.com/services/T[a-zA-Z0-9_]{8,}/B[a-zA-Z0-9_]{8,}/[a-zA-Z0-9_]{24,}"
  "Discord Webhook:::discord(app)?\.com/api/webhooks/[0-9]+/[a-zA-Z0-9_-]+"
  "Twilio API Key:::SK[0-9a-fA-F]{32}"
  "SendGrid API Key:::SG\.[a-zA-Z0-9_-]{22,}\.[a-zA-Z0-9_-]{43,}"

  # Package registry tokens
  "npm Token:::npm_[a-zA-Z0-9]{36}"
  "PyPI Token:::pypi-[a-zA-Z0-9_-]{50,}"

  # Private key markers
  "RSA Private Key:::BEGIN RSA PRIVATE KEY"
  "DSA Private Key:::BEGIN DSA PRIVATE KEY"
  "EC Private Key:::BEGIN EC PRIVATE KEY"
  "OpenSSH Private Key:::BEGIN OPENSSH PRIVATE KEY"
  "PGP Private Key:::BEGIN PGP PRIVATE KEY"
  "Generic Private Key:::BEGIN PRIVATE KEY"

  # Connection strings with credentials
  "Database Connection String:::(mongodb|postgres|postgresql|mysql|mssql|redis|amqp|rabbitmq)://[^[:space:]:]+:[^[:space:]@]+@"
  "JDBC Connection String:::jdbc:[a-zA-Z0-9]+://[^[:space:]]+:[^[:space:]]+@"
)

# Case-insensitive patterns (handled separately with grep -Ei)
SECRET_PATTERNS_CI=(
  "Password Assignment:::(password|passwd|pwd)[[:space:]]*[:=][[:space:]]*['\"][^'\"[:space:]]{4,}"
  "Secret Assignment:::(secret|api_secret|app_secret|client_secret)[[:space:]]*[:=][[:space:]]*['\"][^'\"[:space:]]{4,}"
  "Token Assignment:::(access_token|auth_token|api_token)[[:space:]]*[:=][[:space:]]*['\"][^'\"[:space:]]{8,}"
  "Authorization Header:::authorization[[:space:]]*:[[:space:]]*(bearer|basic|token)[[:space:]]+[a-zA-Z0-9_.+/=-]{10,}"
)

# Filenames that should never be committed
DANGEROUS_FILENAMES=(
  ".claude.json"
  ".env"
  ".env.local"
  ".env.development"
  ".env.production"
  ".env.staging"
  ".env.test"
  "id_rsa"
  "id_dsa"
  "id_ecdsa"
  "id_ed25519"
  "credentials"
  "credentials.json"
  "service-account.json"
  ".htpasswd"
  ".netrc"
  ".pgpass"
  "wp-config.php"
  ".npmrc"
)

DANGEROUS_EXTENSIONS=(
  ".pem"
  ".key"
  ".pfx"
  ".p12"
  ".jks"
  ".keystore"
  ".tfvars"
  ".publishsettings"
)

# Files to exclude from content scanning (the scanner itself contains patterns)
SCAN_EXCLUDE=(
  "scripts/scan-secrets.sh"
)

# Security issue patterns (cybersecurity checks)
SECURITY_PATTERNS=(
  "eval() Usage:::eval[[:space:]]*\("
  "innerHTML Assignment:::\.innerHTML[[:space:]]*="
  "document.write Usage:::document\.write[[:space:]]*\("
  "SQL Injection Risk:::(\"|')[[:space:]]*(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|EXEC).{0,20}\+[[:space:]]*"
  "Shell Injection Risk:::exec[[:space:]]*\([[:space:]]*['\"].*\$"
  "Hardcoded IP Address:::[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}[^0-9/]"
  "Disabled TLS Verification:::rejectUnauthorized[[:space:]]*:[[:space:]]*false"
  "Disabled SSL Verify:::VERIFY_SSL[[:space:]]*=[[:space:]]*[Ff]alse"
  "Weak Crypto Algorithm:::(md5|sha1|DES|RC4)[[:space:]]*[\(,]"
  "Insecure Protocol:::http://[a-zA-Z0-9]"
)

SECURITY_PATTERNS_CI=(
  "Disabled CORS:::access-control-allow-origin[[:space:]]*:[[:space:]]*\*"
  "Debug Mode Enabled:::(debug|DEBUG)[[:space:]]*[:=][[:space:]]*(true|1|yes)"
)

# -------------------------------------------------------------------------
# Helper functions
# -------------------------------------------------------------------------

is_excluded() {
  local file="$1"
  for excluded in "${SCAN_EXCLUDE[@]}"; do
    if [ "$file" = "$excluded" ]; then
      return 0
    fi
  done
  return 1
}

print_header() {
  echo ""
  echo -e "${BOLD}================================================${NC}"
  echo -e "${BOLD}  Security Scan - Secrets & Cybersecurity Check${NC}"
  echo -e "${BOLD}================================================${NC}"
  echo ""
}

print_finding() {
  local severity="$1"
  local label="$2"
  local file="$3"
  local line_num="$4"
  local line_preview="$5"

  if [ "$severity" = "ERROR" ]; then
    echo -e "  ${RED}[BLOCKED]${NC} ${label}"
  elif [ "$severity" = "SECURITY" ]; then
    echo -e "  ${YELLOW}[SECURITY]${NC} ${label}"
  else
    echo -e "  ${YELLOW}[WARNING]${NC} ${label}"
  fi
  echo "           File: ${file}"
  if [ -n "$line_num" ]; then
    echo "           Line: ${line_num}"
  fi
  if [ -n "$line_preview" ]; then
    local truncated
    truncated=$(echo "$line_preview" | head -c 100)
    echo "           Preview: ${truncated}..."
  fi
  echo ""
}

# -------------------------------------------------------------------------
# File list retrieval
# -------------------------------------------------------------------------

get_files() {
  local mode="$1"
  shift

  case "$mode" in
    --staged)
      git diff --cached --name-only --diff-filter=ACMR 2>/dev/null
      ;;
    --all)
      git ls-files 2>/dev/null
      ;;
    --files)
      for f in "$@"; do
        echo "$f"
      done
      ;;
    *)
      echo "Usage: $0 --staged | --all | --files <file1> <file2> ..." >&2
      exit 2
      ;;
  esac
}

get_content() {
  local mode="$1"
  local file="$2"

  case "$mode" in
    --staged)
      git show ":${file}" 2>/dev/null || true
      ;;
    *)
      cat "$file" 2>/dev/null || true
      ;;
  esac
}

is_binary() {
  local mode="$1"
  local file="$2"

  case "$file" in
    *.png|*.jpg|*.jpeg|*.gif|*.ico|*.bmp|*.webp|*.svg) return 0 ;;
    *.zip|*.gz|*.tar|*.rar|*.7z|*.bz2) return 0 ;;
    *.exe|*.dll|*.so|*.dylib|*.bin) return 0 ;;
    *.woff|*.woff2|*.ttf|*.eot|*.otf) return 0 ;;
    *.pdf|*.doc|*.docx|*.xls|*.xlsx) return 0 ;;
    *.mp3|*.mp4|*.wav|*.avi|*.mov) return 0 ;;
    *) return 1 ;;
  esac
}

# -------------------------------------------------------------------------
# Check 1: Dangerous filenames
# -------------------------------------------------------------------------

check_filenames() {
  local mode="$1"
  shift
  local files
  files=$(get_files "$mode" "$@")

  if [ -z "$files" ]; then
    return
  fi

  echo -e "${BOLD}[1/4] Checking filenames for dangerous files...${NC}"

  while IFS= read -r file; do
    [ -z "$file" ] && continue
    local base
    base=$(basename "$file")

    for dangerous in "${DANGEROUS_FILENAMES[@]}"; do
      if [ "$base" = "$dangerous" ]; then
        print_finding "ERROR" "Dangerous file: ${dangerous}" "$file" "" ""
        FOUND_SECRETS=$((FOUND_SECRETS + 1))
      fi
    done

    for ext in "${DANGEROUS_EXTENSIONS[@]}"; do
      if [[ "$file" == *"$ext" ]]; then
        print_finding "ERROR" "Dangerous file extension: ${ext}" "$file" "" ""
        FOUND_SECRETS=$((FOUND_SECRETS + 1))
      fi
    done
  done <<< "$files"
}

# -------------------------------------------------------------------------
# Check 2: Content scanning for secret patterns
# -------------------------------------------------------------------------

scan_patterns() {
  local content="$1"
  local file="$2"
  local label="$3"
  local regex="$4"
  local case_insensitive="${5:-false}"

  local matches
  if [ "$case_insensitive" = "true" ]; then
    matches=$(echo "$content" | grep -nEi "$regex" 2>/dev/null || true)
  else
    matches=$(echo "$content" | grep -nE "$regex" 2>/dev/null || true)
  fi

  if [ -n "$matches" ]; then
    while IFS= read -r match_line; do
      [ -z "$match_line" ] && continue
      local line_num="${match_line%%:*}"
      local line_text="${match_line#*:}"
      print_finding "ERROR" "$label" "$file" "$line_num" "$line_text"
      FOUND_SECRETS=$((FOUND_SECRETS + 1))
    done <<< "$matches"
  fi
}

check_content() {
  local mode="$1"
  shift
  local files
  files=$(get_files "$mode" "$@")

  if [ -z "$files" ]; then
    return
  fi

  echo -e "${BOLD}[2/4] Scanning file contents for secrets...${NC}"

  while IFS= read -r file; do
    [ -z "$file" ] && continue

    # Skip the scanner itself (contains pattern definitions that match)
    if is_excluded "$file"; then
      continue
    fi

    # Skip binary files
    if is_binary "$mode" "$file"; then
      continue
    fi

    local content
    content=$(get_content "$mode" "$file")

    # Skip empty content
    [ -z "$content" ] && continue

    # Skip files larger than 1MB
    local size
    size=$(echo "$content" | wc -c)
    if [ "$size" -gt 1048576 ]; then
      echo -e "  ${YELLOW}[SKIP]${NC} ${file} (>1MB)"
      continue
    fi

    # Case-sensitive patterns
    for entry in "${SECRET_PATTERNS[@]}"; do
      local label="${entry%%:::*}"
      local regex="${entry##*:::}"
      scan_patterns "$content" "$file" "$label" "$regex" "false"
    done

    # Case-insensitive patterns
    for entry in "${SECRET_PATTERNS_CI[@]}"; do
      local label="${entry%%:::*}"
      local regex="${entry##*:::}"
      scan_patterns "$content" "$file" "$label" "$regex" "true"
    done
  done <<< "$files"
}

# -------------------------------------------------------------------------
# Check 3: Cybersecurity checks
# -------------------------------------------------------------------------

check_security() {
  local mode="$1"
  shift
  local files
  files=$(get_files "$mode" "$@")

  if [ -z "$files" ]; then
    return
  fi

  echo -e "${BOLD}[3/4] Running cybersecurity checks...${NC}"

  while IFS= read -r file; do
    [ -z "$file" ] && continue

    # Skip the scanner itself
    if is_excluded "$file"; then
      continue
    fi

    # Only check code files
    case "$file" in
      *.js|*.ts|*.jsx|*.tsx|*.py|*.rb|*.go|*.java|*.php|*.sh|*.bash|*.yaml|*.yml|*.xml|*.html|*.htm|*.css|*.sql)
        ;;
      *)
        continue
        ;;
    esac

    if is_binary "$mode" "$file"; then
      continue
    fi

    local content
    content=$(get_content "$mode" "$file")
    [ -z "$content" ] && continue

    for entry in "${SECURITY_PATTERNS[@]}"; do
      local label="${entry%%:::*}"
      local regex="${entry##*:::}"
      local matches
      matches=$(echo "$content" | grep -nE "$regex" 2>/dev/null || true)
      if [ -n "$matches" ]; then
        while IFS= read -r match_line; do
          [ -z "$match_line" ] && continue
          local line_num="${match_line%%:*}"
          local line_text="${match_line#*:}"
          print_finding "SECURITY" "$label" "$file" "$line_num" "$line_text"
          FOUND_SECURITY=$((FOUND_SECURITY + 1))
        done <<< "$matches"
      fi
    done

    for entry in "${SECURITY_PATTERNS_CI[@]}"; do
      local label="${entry%%:::*}"
      local regex="${entry##*:::}"
      local matches
      matches=$(echo "$content" | grep -nEi "$regex" 2>/dev/null || true)
      if [ -n "$matches" ]; then
        while IFS= read -r match_line; do
          [ -z "$match_line" ] && continue
          local line_num="${match_line%%:*}"
          local line_text="${match_line#*:}"
          print_finding "SECURITY" "$label" "$file" "$line_num" "$line_text"
          FOUND_SECURITY=$((FOUND_SECURITY + 1))
        done <<< "$matches"
      fi
    done
  done <<< "$files"
}

# -------------------------------------------------------------------------
# Check 4: High-entropy string detection
# -------------------------------------------------------------------------

check_high_entropy() {
  local mode="$1"
  shift
  local files
  files=$(get_files "$mode" "$@")

  if [ -z "$files" ]; then
    return
  fi

  echo -e "${BOLD}[4/4] Checking for high-entropy strings...${NC}"

  while IFS= read -r file; do
    [ -z "$file" ] && continue

    # Skip the scanner itself
    if is_excluded "$file"; then
      continue
    fi

    case "$file" in
      *.js|*.ts|*.jsx|*.tsx|*.py|*.rb|*.go|*.java|*.yaml|*.yml|*.toml|*.ini|*.cfg|*.conf|*.sh|*.bash|*.env*)
        ;;
      *)
        continue
        ;;
    esac

    if is_binary "$mode" "$file"; then
      continue
    fi

    local content
    content=$(get_content "$mode" "$file")
    [ -z "$content" ] && continue

    # Long hex strings (32+ chars) - possible keys
    local hex_matches
    hex_matches=$(echo "$content" | grep -nE '[0-9a-fA-F]{32,}' 2>/dev/null || true)
    if [ -n "$hex_matches" ]; then
      while IFS= read -r match_line; do
        [ -z "$match_line" ] && continue
        local line_text="${match_line#*:}"
        # Skip known false positives
        if echo "$line_text" | grep -qEi '(commit|sha256|sha1|sha512|hash|checksum|integrity|uuid|guid|color|#[0-9a-fA-F])'; then
          continue
        fi
        local line_num="${match_line%%:*}"
        print_finding "WARN" "Long hex string (possible secret)" "$file" "$line_num" "$line_text"
        WARNINGS=$((WARNINGS + 1))
      done <<< "$hex_matches"
    fi

    # Long base64 strings (40+ chars) in assignments
    local b64_matches
    b64_matches=$(echo "$content" | grep -nE '[:=][[:space:]]*["\x27]?[A-Za-z0-9+/]{40,}={0,2}' 2>/dev/null || true)
    if [ -n "$b64_matches" ]; then
      while IFS= read -r match_line; do
        [ -z "$match_line" ] && continue
        local line_num="${match_line%%:*}"
        local line_text="${match_line#*:}"
        print_finding "WARN" "Long base64 string (possible encoded secret)" "$file" "$line_num" "$line_text"
        WARNINGS=$((WARNINGS + 1))
      done <<< "$b64_matches"
    fi
  done <<< "$files"
}

# -------------------------------------------------------------------------
# Main
# -------------------------------------------------------------------------

main() {
  local mode="${1:---staged}"

  print_header

  check_filenames "$@"
  check_content "$@"
  check_security "$@"
  check_high_entropy "$@"

  echo -e "${BOLD}------------------------------------------------${NC}"

  if [ "$FOUND_SECRETS" -gt 0 ]; then
    echo -e "${RED}${BOLD}  BLOCKED: ${FOUND_SECRETS} secret(s) detected!${NC}"
    echo ""
    echo "  Secrets MUST NOT be committed or packaged."
    echo "  Actions:"
    echo "    1. Remove the secret and use environment variables instead"
    echo "    2. Add the file to .gitignore if it should never be tracked"
    echo "    3. Use git commit --no-verify to skip (NOT recommended)"
    echo ""
    if [ "$FOUND_SECURITY" -gt 0 ]; then
      echo -e "${YELLOW}${BOLD}  Also found ${FOUND_SECURITY} security issue(s) above.${NC}"
      echo ""
    fi
    exit 1
  fi

  if [ "$FOUND_SECURITY" -gt 0 ]; then
    echo -e "${YELLOW}${BOLD}  WARNING: ${FOUND_SECURITY} security issue(s) found.${NC}"
    echo "  Review the issues above before proceeding."
    echo ""
  fi

  if [ "$WARNINGS" -gt 0 ]; then
    echo -e "${YELLOW}${BOLD}  PASSED with ${WARNINGS} warning(s).${NC}"
    echo "  Please review the warnings above."
    echo ""
    exit 0
  fi

  echo -e "${GREEN}${BOLD}  PASSED: No secrets or security issues detected.${NC}"
  echo ""
  exit 0
}

main "$@"
