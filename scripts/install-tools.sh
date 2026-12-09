#!/usr/bin/env bash
# install-tools.sh — install DEADFALL's optional offensive-recon toolchain.
#
# Works on:
#   - Debian/Ubuntu (incl. the DEADFALL container's python:3.12-slim base)  -> apt + GitHub release binaries
#   - macOS (Apple Silicon or Intel)                                     -> Homebrew
#
# One source of truth: Dockerfile.tools runs this with --container; run it
# directly on a host for a source (`uv run`) deployment.
#
# Integrity: GitHub-release binaries are verified against each release's
# published checksums file when one exists (SHA-256). Versions default to the
# latest release; pin any tool by exporting <NAME>_VERSION=x.y.z (see VERSIONS).
#
# Usage:
#   scripts/install-tools.sh [--container] [--strict] [--only=a,b,c]
#                            [--bindir=/usr/local/bin] [--allow-unverified]
#
#   --container         running inside the DEADFALL image build (root, Debian).
#   --strict            treat every tool failure as fatal (default: optional
#                       tools warn and continue; core tools always fatal).
#   --only=a,b          install just these tools (comma-separated).
#   --bindir=DIR        where binaries go (default: /usr/local/bin, or
#                       $HOME/.local/bin on macOS/non-root host).
#   --allow-unverified  proceed when a release ships no checksum file.
set -euo pipefail

# ---------------------------------------------------------------------------
# Pinned versions. Empty / "latest" => resolve the newest GitHub release.
# To pin: set e.g. NUCLEI_VERSION=3.3.7 (or export it before running).
# Integrity is checksum-verified regardless of whether a version is pinned.
# ---------------------------------------------------------------------------
: "${NUCLEI_VERSION:=latest}"
: "${HTTPX_VERSION:=latest}"
: "${SUBFINDER_VERSION:=latest}"
: "${NAABU_VERSION:=latest}"
: "${DNSX_VERSION:=latest}"
: "${ALTERX_VERSION:=latest}"
: "${TLSX_VERSION:=latest}"
: "${ASNMAP_VERSION:=latest}"
: "${KATANA_VERSION:=latest}"
: "${INTERACTSH_VERSION:=latest}"
: "${FFUF_VERSION:=latest}"
: "${ASTGREP_VERSION:=latest}"
: "${KITERUNNER_VERSION:=latest}"
: "${SQLMAP_VERSION:=latest}"   # git tag; "latest" => default branch
: "${DALFOX_VERSION:=3.3.0}"
: "${BBOT_VERSION:=3.1.0}"
: "${PLAYWRIGHT_VERSION:=1.65.2}"

# ---------------------------------------------------------------------------
# Flags
# ---------------------------------------------------------------------------
CONTAINER=0
STRICT=0
ONLY=""
BINDIR=""
ALLOW_UNVERIFIED=0
for a in "$@"; do
  case "$a" in
    --container) CONTAINER=1 ;;
    --strict) STRICT=1 ;;
    --only=*) ONLY=",${a#*=}," ;;
    --bindir=*) BINDIR="${a#*=}" ;;
    --allow-unverified) ALLOW_UNVERIFIED=1 ;;
    -h|--help) sed -n '2,32p' "$0"; exit 0 ;;
    *) echo "unknown flag: $a" >&2; exit 2 ;;
  esac
done

# One temp root for all downloads, cleaned on exit (avoids per-function
# RETURN traps, which are not function-local and break under `set -u`).
_TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/deadfall-tools.XXXXXX")"
trap 'rm -rf "$_TMP_ROOT"' EXIT

OS="$(uname -s)"
MACH="$(uname -m)"
case "$MACH" in
  x86_64|amd64) ARCH_GO=amd64; ARCH_SYN='amd64|x86_64|x86-64' ;;
  aarch64|arm64) ARCH_GO=arm64; ARCH_SYN='arm64|aarch64' ;;
  *) echo "unsupported architecture: $MACH" >&2; exit 2 ;;
esac

# Track results for the final summary.
declare -a OK_TOOLS=() SKIP_TOOLS=() FAIL_TOOLS=()
RC=0

log()  { printf '\033[1;34m[tools]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[tools]\033[0m %s\n' "$*" >&2; }
err()  { printf '\033[1;31m[tools]\033[0m %s\n' "$*" >&2; }

want() { [ -z "$ONLY" ] || case "$ONLY" in *,"$1",*) return 0;; *) return 1;; esac; }

# Run one tool install. $1=name $2=core(1/0) $3..=command.
# Optional tools warn+continue unless --strict; core tools always fail the run.
attempt() {
  local name="$1" core="$2"; shift 2
  want "$name" || return 0
  log "installing $name ..."
  if "$@"; then
    OK_TOOLS+=("$name"); return 0
  fi
  if [ "$core" = 1 ] || [ "$STRICT" = 1 ]; then
    FAIL_TOOLS+=("$name"); RC=1; err "FAILED (fatal): $name"
  else
    SKIP_TOOLS+=("$name"); warn "skipped (optional, non-fatal): $name"
  fi
  return 0
}

# =====================================================================
# macOS host path: Homebrew handles download + integrity + PATH.
# =====================================================================
install_macos() {
  : "${BINDIR:=$HOME/.local/bin}"
  mkdir -p "$BINDIR"
  command -v brew >/dev/null 2>&1 || {
    err "Homebrew not found. Install it from https://brew.sh then re-run."; exit 1; }
  log "macOS detected — using Homebrew (ProjectDiscovery tap for the PD suite)."
  brew tap projectdiscovery/tap >/dev/null 2>&1 || true

  brew_install() { # name core formula
    attempt "$1" "$2" brew_do "$3"
  }
  brew_do() { brew list "$1" >/dev/null 2>&1 || brew install "$1"; }

  # ProjectDiscovery suite
  for t in nuclei httpx subfinder naabu dnsx alterx tlsx asnmap katana interactsh; do
    local f="projectdiscovery/tap/$t"
    [ "$t" = interactsh ] && f="projectdiscovery/tap/interactsh-client"
    brew_install "$t" 0 "$f"
  done
  # Others
  brew_install ffuf 0 ffuf
  brew_install sqlmap 0 sqlmap
  brew_install exiftool 0 exiftool
  brew_install ast-grep 0 ast-grep
  brew_install masscan 0 masscan
  brew_install nmap 1 nmap
  brew_install dalfox 1 dalfox
  attempt bbot 1 install_bbot
  attempt playwright 1 install_playwright
  attempt wafw00f 0 install_wafw00f   # pip (cross-platform; no brew formula)
  # kiterunner / protoscope: not reliably in brew; best-effort via tap/go.
  attempt kiterunner 0 brew_do kiterunner || true
}

# =====================================================================
# Linux (Debian) path: apt for system tools, GitHub releases for the rest.
# =====================================================================
APT_DID=0
apt_install() { # pkgs...
  if [ "$CONTAINER" = 1 ] || [ "$(id -u)" = 0 ]; then SUDO=""; else SUDO="sudo"; fi
  if [ "$APT_DID" = 0 ]; then
    $SUDO apt-get update -y >/dev/null
    APT_DID=1
  fi
  DEBIAN_FRONTEND=noninteractive $SUDO apt-get install -y --no-install-recommends "$@" >/dev/null
}

# Resolve repo+pin to the release's API URL, writing its JSON to $3.
# Honors an exact pin (tries "<ver>" and "v<ver>") or falls back to latest.
fetch_release() { # repo pinned outfile
  local repo="$1" pinned="${2:-latest}" out="$3" t
  if [ -n "$pinned" ] && [ "$pinned" != latest ]; then
    for t in "$pinned" "v$pinned"; do
      if curl -fsSL "https://api.github.com/repos/$repo/releases/tags/$t" -o "$out" 2>/dev/null; then
        return 0
      fi
    done
    return 1
  fi
  curl -fsSL "https://api.github.com/repos/$repo/releases/latest" -o "$out"
}

# Pick the best matching asset (+ checksum asset) for os/arch from release JSON.
# Prints two lines: <download_url> and <checksum_url|-> .  Exits 3 if no match.
pick_asset() { # release_json_file namehint
  ARCH_SYN="$ARCH_SYN" OSN="$OSN" HINT="${2:-}" python3 - "$1" <<'PY'
import os, re, sys, json
rel = json.load(open(sys.argv[1]))
assets = [(a["name"], a["browser_download_url"]) for a in rel.get("assets", [])]
arch = os.environ["ARCH_SYN"]; osn = os.environ["OSN"]; hint = os.environ.get("HINT","")
def is_ck(n): return bool(re.search(r"checksums?|\.sha256(sum)?$|SHA256", n, re.I))
cands = []
for name, url in assets:
    if is_ck(name): continue
    if not re.search(osn, name, re.I): continue
    if not re.search(arch, name, re.I): continue
    if hint and not re.search(hint, name, re.I): continue
    if re.search(r"\.(deb|rpm|msi|exe|dmg|pkg|sig|asc|sbom|json)$", name, re.I): continue
    cands.append((name, url))
# prefer real archives, then shortest name
cands.sort(key=lambda t: (0 if re.search(r"\.(zip|tar\.gz|tgz)$", t[0]) else 1, len(t[0])))
if not cands:
    sys.exit(3)
name, url = cands[0]
ck = "-"
wide = [u for n,u in assets if is_ck(n) and re.search(r"checksums?", n, re.I)]
side = [u for n,u in assets if is_ck(n) and n.lower().startswith(name.lower())]
if side: ck = side[0]
elif wide: ck = wide[0]
print(url); print(ck)
PY
}

verify_sum() { # file checksum_url archive_basename [allow]
  local file="$1" ck="$2" base="$3" allow="${4:-0}"
  if [ "$ck" = "-" ]; then
    if [ "$ALLOW_UNVERIFIED" = 1 ] || [ "$allow" = 1 ]; then
      warn "  no checksum published upstream for $base — installing UNVERIFIED"; return 0
    fi
    err "  no checksum file for $base (use --allow-unverified to override)"; return 1
  fi
  local sums; sums="$(dirname "$file")/sums.txt"
  curl -fsSL "$ck" -o "$sums"
  local want_hash
  want_hash="$(grep -iE "([0-9a-f]{64}).*(^|[ /])$(printf '%s' "$base" | sed 's/[.[\*^$]/\\&/g')$" "$sums" | grep -oiE '^[0-9a-f]{64}' | head -1)"
  if [ -z "$want_hash" ]; then
    want_hash="$(grep -oiE '^[0-9a-f]{64}' "$sums" | head -1)"  # single-hash .sha256 sidecar
  fi
  [ -n "$want_hash" ] || { err "  could not find a sha256 for $base"; return 1; }
  local got; got="$(sha256sum "$file" | awk '{print $1}')"
  [ "$got" = "$want_hash" ] || { err "  checksum MISMATCH for $base"; return 1; }
  log "  checksum OK ($base)"
}

# Download repo release, verify, extract, install the named binary.
gh_install() { # repo bin versionvar namehint [allow_unverified]
  local repo="$1" bin="$2" ver="$3" hint="${4:-}" allow="${5:-0}"
  local tmp; tmp="$(mktemp -d "$_TMP_ROOT/gh.XXXXXX")"
  fetch_release "$repo" "$ver" "$tmp/rel.json" || { err "  cannot resolve release for $repo ($ver)"; return 1; }
  local urls; urls="$(pick_asset "$tmp/rel.json" "$hint")" || { err "  no $OSN/$ARCH_GO asset for $repo"; return 1; }
  local url ck; url="$(sed -n 1p <<<"$urls")"; ck="$(sed -n 2p <<<"$urls")"
  local base; base="$(basename "$url")"
  curl -fsSL "$url" -o "$tmp/$base"
  verify_sum "$tmp/$base" "$ck" "$base" "$allow" || return 1
  case "$base" in
    *.zip) unzip -o -q "$tmp/$base" -d "$tmp" ;;
    *.tar.gz|*.tgz) tar -xzf "$tmp/$base" -C "$tmp" ;;
    *.gz) gunzip -c "$tmp/$base" > "$tmp/$bin" ;;
    *) cp "$tmp/$base" "$tmp/$bin" ;;
  esac
  local found; found="$(find "$tmp" -type f -name "$bin" | head -1)"
  [ -n "$found" ] || found="$(find "$tmp" -type f -perm -u+x ! -name '*.txt' ! -name 'sums.txt' | head -1)"
  [ -n "$found" ] || { err "  binary '$bin' not found in $base"; return 1; }
  install -m 0755 "$found" "$BINDIR/$bin"
  "$BINDIR/$bin" -version >/dev/null 2>&1 || "$BINDIR/$bin" --version >/dev/null 2>&1 || true
  log "  installed $bin -> $BINDIR/$bin"
}

install_sqlmap() {
  local ref="$SQLMAP_VERSION" args="--depth 1"
  [ "$ref" = latest ] && ref="" || args="$args -b $ref"
  rm -rf /opt/sqlmap
  # shellcheck disable=SC2086
  git clone $args https://github.com/sqlmapproject/sqlmap.git /opt/sqlmap
  cat > "$BINDIR/sqlmap" <<'EOF'
#!/usr/bin/env bash
exec python3 /opt/sqlmap/sqlmap.py "$@"
EOF
  chmod 0755 "$BINDIR/sqlmap"
  sqlmap --version >/dev/null 2>&1
}

# A small, hermetic web-content wordlist so ffuf works out of the box without a
# network fetch at build time. Installed to a fixed path the seeded ffuf custom
# tool points at (scripts/seed_offensive_tools.py). Operators who want a larger
# list (e.g. SecLists) can drop it alongside and call ffuf via bash with -w.
WORDLIST_DIR="${WORDLIST_DIR:-/usr/share/wordlists}"
# The list the seeded ffuf tool points at (fast, ~38k entries); see
# scripts/seed_offensive_tools.py. install_wordlist guarantees it exists.
FFUF_DEFAULT="$WORDLIST_DIR/onelistforallmicro.txt"
ONELIST_BASE="${ONELIST_BASE:-https://raw.githubusercontent.com/six2dez/OneListForAll/refs/heads/main}"
install_wordlist() {
  mkdir -p "$WORDLIST_DIR"
  # Always ship a tiny hermetic fallback list (no network required).
  cat > "$WORDLIST_DIR/deadfall-common.txt" <<'EOF'
admin
administrator
login
logout
signin
signup
register
dashboard
account
accounts
user
users
profile
settings
config
configuration
api
api/v1
api/v2
graphql
rest
swagger
swagger-ui
openapi
docs
doc
help
status
health
healthz
ping
version
info
metrics
debug
test
testing
dev
staging
prod
backup
backups
bak
old
new
tmp
temp
cache
logs
log
error
errors
upload
uploads
download
downloads
files
file
images
img
media
assets
static
public
private
internal
secret
secrets
hidden
.git
.git/config
.gitignore
.env
.env.local
.env.production
.htaccess
.htpasswd
.svn
.ds_store
web.config
robots.txt
sitemap.xml
crossdomain.xml
humans.txt
security.txt
.well-known/security.txt
phpinfo.php
info.php
server-status
server-info
cgi-bin
wp-admin
wp-login.php
wp-content
wp-includes
wp-json
xmlrpc.php
administrator/index.php
console
manager
management
portal
cp
cpanel
webmail
mail
email
search
query
report
reports
export
import
data
db
database
sql
dump
cart
checkout
order
orders
product
products
catalog
category
categories
item
items
payment
payments
invoice
invoices
transaction
transactions
auth
oauth
token
tokens
session
sessions
password
passwd
reset
forgot
change-password
verify
verification
confirm
activate
notification
notifications
message
messages
inbox
feed
comment
comments
post
posts
blog
news
article
articles
page
pages
content
home
index
main
default
EOF
  # Pull the OneListForAll content-discovery lists (upstream main branch, so
  # unversioned/unverified data; the seeded ffuf tool uses the micro list, the
  # larger short list is for manual deep fuzzing via bash). Best effort: on a
  # failed/empty fetch we fall back to the bundled list so ffuf always works.
  local got_micro=0 name n
  for name in onelistforallmicro.txt onelistforallshort.txt; do
    if curl -fsSL --retry 2 -o "$WORDLIST_DIR/$name" "$ONELIST_BASE/$name" \
       && [ "$(wc -l < "$WORDLIST_DIR/$name" 2>/dev/null || echo 0)" -gt 1000 ]; then
      log "  fetched $name ($(wc -l < "$WORDLIST_DIR/$name") lines)"
      [ "$name" = onelistforallmicro.txt ] && got_micro=1
    else
      warn "  could not fetch $name (offline?); skipping"
      rm -f "$WORDLIST_DIR/$name"
    fi
  done
  # Guarantee the seeded ffuf path exists even if the micro fetch failed.
  if [ "$got_micro" != 1 ]; then
    cp "$WORDLIST_DIR/deadfall-common.txt" "$FFUF_DEFAULT"
    warn "  micro list unavailable; using bundled fallback as $FFUF_DEFAULT"
  fi
  n=$(wc -l < "$FFUF_DEFAULT" 2>/dev/null || echo 0)
  log "  ffuf default wordlist: $FFUF_DEFAULT ($n lines)"
  [ -s "$FFUF_DEFAULT" ]
}

install_astgrep() {
  # ast-grep ships no release checksums; PyPI wheels are hash-verified by pip.
  local spec="ast-grep-cli"
  [ "$ASTGREP_VERSION" != latest ] && spec="ast-grep-cli==$ASTGREP_VERSION"
  python3 -m pip install --no-cache-dir --break-system-packages "$spec" 2>/dev/null \
    || python3 -m pip install --no-cache-dir "$spec"
  command -v ast-grep >/dev/null 2>&1
}

install_wafw00f() {
  # wafw00f is pip-only; PyPI wheels are hash-verified by pip. Cross-platform.
  local spec="wafw00f"
  [ "${WAFW00F_VERSION:-latest}" != latest ] && spec="wafw00f==$WAFW00F_VERSION"
  python3 -m pip install --no-cache-dir --break-system-packages "$spec" 2>/dev/null \
    || python3 -m pip install --no-cache-dir "$spec"
  command -v wafw00f >/dev/null 2>&1
}

python_tool_env() {
  : "${DEADFALL_TOOLS_ENV:=$BINDIR/../lib/deadfall-tools}"
  if [ ! -x "$DEADFALL_TOOLS_ENV/bin/python" ]; then
    python3 -m venv "$DEADFALL_TOOLS_ENV"
  fi
}

install_bbot() {
  python_tool_env
  "$DEADFALL_TOOLS_ENV/bin/python" -m pip install --no-cache-dir "bbot==$BBOT_VERSION"
  ln -sf "$DEADFALL_TOOLS_ENV/bin/bbot" "$BINDIR/bbot"
}

install_playwright() {
  python_tool_env
  "$DEADFALL_TOOLS_ENV/bin/python" -m pip install --no-cache-dir "playwright==$PLAYWRIGHT_VERSION"
  ln -sf "$DEADFALL_TOOLS_ENV/bin/playwright" "$BINDIR/playwright"
  if [ "$CONTAINER" = 1 ]; then
    "$BINDIR/playwright" install --with-deps chromium
  else
    "$BINDIR/playwright" install chromium
  fi
}

install_linux() {
  OSN=linux
  : "${BINDIR:=/usr/local/bin}"
  log "Linux/Debian detected — apt + GitHub releases (arch=$ARCH_GO) -> $BINDIR"

  # System packages: runtime libs + tools best served by the distro.
  attempt apt-base 1 apt_install ca-certificates curl wget git unzip tar gzip perl python3 python3-venv libatomic1 libcap2-bin
  attempt exiftool  0 apt_install libimage-exiftool-perl
  attempt libpcap   0 apt_install libpcap0.8         # naabu runtime dep
  attempt masscan   0 apt_install masscan            # needs CAP_NET_RAW at runtime
  attempt nmap      1 apt_install nmap
  attempt dalfox    1 gh_install hahwul/dalfox dalfox "$DALFOX_VERSION"
  attempt bbot      1 install_bbot
  attempt playwright 1 install_playwright

  # ProjectDiscovery suite (uniform release layout + checksums.txt).
  attempt nuclei    0 gh_install projectdiscovery/nuclei    nuclei    "$NUCLEI_VERSION"
  attempt httpx     0 gh_install projectdiscovery/httpx     httpx     "$HTTPX_VERSION"
  attempt subfinder 0 gh_install projectdiscovery/subfinder subfinder "$SUBFINDER_VERSION"
  attempt naabu     0 gh_install projectdiscovery/naabu     naabu     "$NAABU_VERSION"
  attempt dnsx      0 gh_install projectdiscovery/dnsx      dnsx      "$DNSX_VERSION"
  attempt alterx    0 gh_install projectdiscovery/alterx    alterx    "$ALTERX_VERSION"
  attempt tlsx      0 gh_install projectdiscovery/tlsx      tlsx      "$TLSX_VERSION"
  attempt asnmap    0 gh_install projectdiscovery/asnmap    asnmap    "$ASNMAP_VERSION"
  attempt katana    0 gh_install projectdiscovery/katana    katana    "$KATANA_VERSION"
  attempt interactsh 0 gh_install projectdiscovery/interactsh interactsh-client "$INTERACTSH_VERSION"

  # Other web/content tools.
  attempt ffuf        0 gh_install ffuf/ffuf                 ffuf        "$FFUF_VERSION"
  attempt ast-grep    0 install_astgrep                      # via pip (PyPI-hash verified)
  attempt wafw00f     0 install_wafw00f                      # via pip (PyPI-hash verified)
  attempt kiterunner  0 gh_install assetnote/kiterunner      kr          "$KITERUNNER_VERSION"
  attempt sqlmap      0 install_sqlmap

  # Content-discovery wordlist for ffuf (fixed path the seeded ffuf tool uses).
  attempt wordlist    0 install_wordlist

  # Raw-socket file capabilities so the non-root container user can run masscan
  # and naabu SYN mode. cap_add on the container (docker-compose.tools.yml)
  # supplies the bounding set; these file caps let the unprivileged exec use it.
  attempt rawcaps     0 grant_raw_caps

  # Nuclei community templates — required for nuclei to find anything.
  # Downloaded at image build time so every container starts with templates.
  attempt nuclei-templates 0 install_nuclei_templates
}

install_nuclei_templates() {
  # nuclei -update-templates fetches projectdiscovery/nuclei-templates from
  # GitHub and writes them to the nuclei user's home templates directory.
  # Run as the app user (uid 1000 / deadfall) so the path matches the runtime.
  local app_user="${APP_USER:-deadfall}"
  if id "$app_user" >/dev/null 2>&1; then
    su -s /bin/sh "$app_user" -c "nuclei -update-templates -disable-update-check 2>&1" \
      | grep -Ei "template|download|update|error|ERR" | tail -5 || true
  else
    nuclei -update-templates -disable-update-check 2>&1 | grep -Ei "template|download|update|error" | tail -5 || true
  fi
  # Verify at least some templates landed
  local tdir; tdir=$(find /home /root -name "nuclei-templates" -maxdepth 4 -type d 2>/dev/null | head -1)
  [ -n "$tdir" ] && [ "$(find "$tdir" -name "*.yaml" 2>/dev/null | wc -l | tr -d ' ')" -gt 100 ]
}

grant_raw_caps() {
  command -v setcap >/dev/null 2>&1 || { warn "  setcap missing (libcap2-bin); skipping raw-cap grant"; return 1; }
  local ok=1 p
  for b in masscan naabu; do
    p="$(command -v "$b" 2>/dev/null)" || continue
    [ -n "$p" ] || continue
    if setcap cap_net_raw,cap_net_admin+eip "$p"; then
      log "  granted cap_net_raw -> $p"
    else
      warn "  setcap failed for $p"; ok=0
    fi
  done
  [ "$ok" = 1 ]
}

# =====================================================================
main() {
  case "$OS" in
    Darwin) install_macos ;;
    Linux)  install_linux ;;
    *) err "unsupported OS: $OS"; exit 2 ;;
  esac

  echo
  log "summary:"
  [ "${#OK_TOOLS[@]}"   -gt 0 ] && printf '  installed: %s\n' "${OK_TOOLS[*]}"
  [ "${#SKIP_TOOLS[@]}" -gt 0 ] && printf '  skipped  : %s\n' "${SKIP_TOOLS[*]}"
  [ "${#FAIL_TOOLS[@]}" -gt 0 ] && printf '  FAILED   : %s\n' "${FAIL_TOOLS[*]}"
  echo
  if [ "$OS" = Linux ]; then
    warn "note: masscan and naabu SYN-mode need CAP_NET_RAW at runtime;"
    warn "      docker-compose.tools.yml grants it (cap_add: NET_RAW). The seeded"
    warn "      naabu tool uses connect scan ('-s c') so it works with or without it."
    warn "note: kiterunner needs .kite route files; interactsh-client needs a"
    warn "      reachable OOB server. Install only placed the binaries."
  fi
  exit $RC
}
main
