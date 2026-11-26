#!/usr/bin/env bash
#
# Hackfred — external binary installer
# ====================================
#
# Installs every external command-line tool used by the MCP tools, the manual
# scan tab, the chain/technique executor and the pipeline HTTP/script steps.
#
# Supported platforms:
#   * Debian / Ubuntu / Kali / Parrot       (apt)
#   * Fedora / RHEL / Rocky / AlmaLinux     (dnf)
#   * Arch Linux / Manjaro                  (pacman)
#   * Alpine Linux                          (apk)  [no systemd-run sandbox]
#   * macOS                                 (Homebrew) [no systemd-run sandbox]
#   * Windows                               -> use WSL2 and run this script inside it
#
# Usage:
#   ./install-binaries.sh [options]
#
# Options:
#   -y, --yes           Never ask for confirmation (non-interactive).
#       --prefix DIR    Install prefix (default: $HOME/.local).
#       --skip-go       Do not install the Go-based recon tools.
#       --skip-pipx     Do not install the Python-based tools via pipx.
#       --skip-python   Do not touch the project virtualenv / Playwright.
#       --with-seclists Clone SecLists into $SECLISTS_DIR.
#       --dry-run       Print the commands without executing them.
#       --verify-only   Only check which tools are present.
#   -h, --help          Show this help.
#
# Environment:
#   SECLISTS_DIR    Where SecLists is cloned (default: $HOME/SecLists).
#   HACKFRED_PREFIX Alternative to --prefix.
#
# After installation add the prefix to PATH (the script prints the exact line):
#   export PATH="$HOME/.local/bin:$PATH"
#
# This script is intentionally "best effort": a failing optional tool does not
# abort the whole installation. At the end it prints a verification table so
# you can see exactly what is missing.

set -Eeuo pipefail

# ---------------------------------------------------------------------------
# Defaults / argument parsing
# ---------------------------------------------------------------------------
ASSUME_YES=0
SKIP_GO=0
SKIP_PIPX=0
SKIP_PYTHON=0
WITH_SECLISTS=0
DRY_RUN=0
VERIFY_ONLY=0

PREFIX="${HACKFRED_PREFIX:-$HOME/.local}"
SECLISTS_DIR="${SECLISTS_DIR:-$HOME/SecLists}"

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SHARE_DIR="$PREFIX/share/hackfred"

usage() {
  sed -n '2,48p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -y|--yes)        ASSUME_YES=1; shift ;;
    --prefix)        PREFIX="${2:?--prefix requires a directory}"; shift 2 ;;
    --prefix=*)      PREFIX="${1#*=}"; shift ;;
    --skip-go)       SKIP_GO=1; shift ;;
    --skip-pipx)     SKIP_PIPX=1; shift ;;
    --skip-python)   SKIP_PYTHON=1; shift ;;
    --with-seclists) WITH_SECLISTS=1; shift ;;
    --dry-run)       DRY_RUN=1; shift ;;
    --verify-only)   VERIFY_ONLY=1; shift ;;
    -h|--help)       usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

SHARE_DIR="$PREFIX/share/hackfred"
export PATH="$PREFIX/bin:$HOME/go/bin:$PATH"

# ---------------------------------------------------------------------------
# Logging helpers
# ---------------------------------------------------------------------------
if [[ -t 1 ]]; then
  C_RESET=$'\033[0m'; C_BOLD=$'\033[1m'; C_RED=$'\033[31m'
  C_GREEN=$'\033[32m'; C_YELLOW=$'\033[33m'; C_BLUE=$'\033[34m'
else
  C_RESET=""; C_BOLD=""; C_RED=""; C_GREEN=""; C_YELLOW=""; C_BLUE=""
fi

section() { printf '\n%s==> %s%s\n' "$C_BOLD$C_BLUE" "$*" "$C_RESET"; }
log()     { printf '    %s\n' "$*"; }
ok()      { printf '    %s✔%s %s\n' "$C_GREEN" "$C_RESET" "$*"; }
warn()    { printf '    %s!%s %s\n' "$C_YELLOW" "$C_RESET" "$*" >&2; }
die()     { printf '%sERROR:%s %s\n' "$C_RED" "$C_RESET" "$*" >&2; exit 1; }

run() {
  if (( DRY_RUN )); then
    printf '    [dry-run]'
    printf ' %q' "$@"
    printf '\n'
  else
    "$@"
  fi
}

have() { command -v "$1" >/dev/null 2>&1; }

confirm() {
  (( ASSUME_YES )) && return 0
  local answer
  read -r -p "    $1 [y/N] " answer || true
  [[ "$answer" =~ ^[Yy]$ ]]
}

# ---------------------------------------------------------------------------
# OS detection
# ---------------------------------------------------------------------------
OS_FAMILY=""
PKG=""
PKG_INSTALL=()
SUDO=()

detect_os() {
  local uname_s
  uname_s="$(uname -s)"
  case "$uname_s" in
    Darwin)
      OS_FAMILY="macos"; PKG="brew"
      have brew || die "Homebrew is required on macOS: https://brew.sh"
      return
      ;;
    Linux) ;;
    MINGW*|MSYS*|CYGWIN*)
      cat >&2 <<'EOF'
Windows detected. Hackfred targets Linux/macOS.

Use WSL2:
  1. In an elevated PowerShell:  wsl --install -d Ubuntu
  2. Reboot, open Ubuntu, copy the repository inside the Linux filesystem
     (e.g. ~/Hackfred, NOT /mnt/c/...).
  3. Run:  sudo apt update && ./install-binaries.sh -y
  4. Use the TUI from the WSL terminal (Windows Terminal recommended).
EOF
      exit 1
      ;;
    *) die "Unsupported operating system: $uname_s" ;;
  esac

  if [[ -r /etc/os-release ]]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    local id="${ID:-}"; local like="${ID_LIKE:-}"
    case "$id $like" in
      *debian*|*ubuntu*|*kali*|*parrot*|*pop*|*linuxmint*)
        OS_FAMILY="debian"; PKG="apt" ;;
      *fedora*|*rhel*|*centos*|*rocky*|*alma*)
        OS_FAMILY="fedora"; PKG="dnf" ;;
      *arch*|*manjaro*|*endeavouros*)
        OS_FAMILY="arch"; PKG="pacman" ;;
      *alpine*)
        OS_FAMILY="alpine"; PKG="apk" ;;
      *)
        die "Unsupported Linux distribution (ID='$id', ID_LIKE='$like'). Install the packages listed in README.md manually." ;;
    esac
  else
    OS_FAMILY="debian"; PKG="apt"
  fi
}

setup_sudo() {
  if [[ "$PKG" == "brew" ]]; then return; fi
  if [[ "$(id -u)" -ne 0 ]]; then
    if have sudo; then
      SUDO=(sudo)
    else
      die "Root privileges are required to install packages, and sudo is not available."
    fi
  fi
}

pkg_install() {
  local pkgs=("$@")
  ((${#pkgs[@]})) || return 0
  case "$PKG" in
    apt)
      run "${SUDO[@]}" env DEBIAN_FRONTEND=noninteractive apt-get update -qq || warn "apt-get update failed"
      run "${SUDO[@]}" env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${pkgs[@]}" \
        || warn "apt-get could not install: ${pkgs[*]}"
      ;;
    dnf)
      run "${SUDO[@]}" dnf install -y "${pkgs[@]}" || warn "dnf could not install: ${pkgs[*]}"
      ;;
    pacman)
      run "${SUDO[@]}" pacman -Sy --needed --noconfirm "${pkgs[@]}" || warn "pacman could not install: ${pkgs[*]}"
      ;;
    apk)
      run "${SUDO[@]}" apk add --no-cache "${pkgs[@]}" || warn "apk could not install: ${pkgs[*]}"
      ;;
    brew)
      run brew install "${pkgs[@]}" || warn "brew could not install: ${pkgs[*]}"
      ;;
  esac
}

# ---------------------------------------------------------------------------
# Verification table
# ---------------------------------------------------------------------------
# name|critical|used-by
TOOLS=(
  "git|1|git clones"
  "curl|1|downloads"
  "go|0|Go recon tools"
  "pipx|0|Python tools"
  "node|0|MCP servers (npx)"
  "bun|1|TUI"
  "nmap|1|port_scan"
  "nc|1|netcat_probe"
  "dig|1|run_dig"
  "whatweb|1|run_whatweb"
  "wpscan|0|run_wpscan"
  "enum4linux|0|run_enum4linux"
  "subfinder|1|run_subdomain_enum"
  "assetfinder|0|run_assetfinder"
  "amass|0|run_amass_enum"
  "theHarvester|1|run_theharvester"
  "gau|0|run_gau"
  "waymore|1|run_waymore"
  "httpx-pd|1|run_httpx_probe"
  "bbot|0|run_bbot"
  "naabu|1|run_naabu"
  "katana|1|run_katana"
  "dirsearch|1|run_dirsearch"
  "kiterunner|0|run_kiterunner_scan (kr)"
  "kr|1|run_kiterunner_scan"
  "trufflehog|1|run_secret_scan"
  "dnsx|0|run_dnsx"
  "massdns|0|run_massdns"
  "puredns|0|run_puredns"
  "dnsrecon|1|run_dnsrecon"
  "asnmap|0|run_asnmap"
  "uncover|0|run_uncover"
  "subjs|0|run_subjs"
  "linkfinder|0|run_linkfinder"
  "github-subdomains|0|run_github_subdomains"
  "cloud_enum|0|run_cloud_enum"
  "favUp|0|run_fav_up"
  "gowitness|0|run_gowitness"
  "testssl.sh|0|run_testssl"
  "wafw00f|1|run_wafw00f"
  "arjun|0|run_arjun"
  "subjack|0|run_subjack"
  "graphw00f|0|run_graphw00f"
  "nuclei|1|run_nuclei"
  "sqlmap|1|sqlmap chain hops"
)

verify() {
  section "Verification"
  local missing_critical=() missing_optional=()
  for entry in "${TOOLS[@]}"; do
    local name="${entry%%|*}"
    local rest="${entry#*|}"; local critical="${rest%%|*}"
    if have "$name"; then
      ok "$name -> $(command -v "$name")"
    else
      if [[ "$critical" == "1" ]]; then
        missing_critical+=("$name"); printf '    %s✘%s %s (required)\n' "$C_RED" "$C_RESET" "$name"
      else
        missing_optional+=("$name"); printf '    %s-%s %s (optional)\n' "$C_YELLOW" "$C_RESET" "$name"
      fi
    fi
  done

  printf '\n'
  if ((${#missing_critical[@]})); then
    warn "Missing required tools: ${missing_critical[*]}"
    warn "Re-run the installer or install them manually (see README.md § External binaries)."
  else
    ok "All required tools are present."
  fi
  ((${#missing_optional[@]})) && log "Optional tools not installed: ${missing_optional[*]}"
  log "PATH: make sure $PREFIX/bin comes before any other directory."
  return 0
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
detect_os
setup_sudo

printf '%s\n' "${C_BOLD}Hackfred binary installer${C_RESET}"
log "OS family : $OS_FAMILY ($PKG)"
log "Prefix    : $PREFIX"
log "Share dir : $SHARE_DIR"
log "Dry run   : $DRY_RUN"

if (( VERIFY_ONLY )); then
  verify
  exit 0
fi

if ! confirm "Continue?"; then
  log "Aborted."
  exit 0
fi

run mkdir -p "$PREFIX/bin" "$SHARE_DIR"

# ---------------------------------------------------------------------------
# 1. Base packages
# ---------------------------------------------------------------------------
section "Base packages"

case "$PKG" in
  apt)
    pkg_install ca-certificates curl wget git jq unzip tar make gcc g++ pkg-config \
                python3 python3-venv python3-pip pipx \
                nmap netcat-openbsd dnsutils whois perl ruby ruby-dev \
                libpcap-dev systemd
    # whatweb / wpscan / enum4linux / chromium are not in every Debian/Ubuntu
    # release: try the distro packages, fall back to source installs below.
    pkg_install whatweb chromium || true
    pkg_install wpscan || true
    pkg_install enum4linux || true
    ;;
  fedora)
    pkg_install ca-certificates curl wget git jq unzip tar make gcc gcc-c++ pkg-config \
                python3 python3-pip python3-devel pipx nmap nmap-ncat bind-utils whois perl \
                ruby ruby-devel libpcap-devel systemd
    pkg_install whatweb chromium || true
    pkg_install wpscan || true
    pkg_install enum4linux || true
    ;;
  arch)
    pkg_install ca-certificates curl wget git jq unzip tar base-devel \
                python python-pip python-pipx nmap gnu-netcat bind whois perl \
                ruby libpcap systemd
    pkg_install whatweb chromium || true
    pkg_install wpscan || true
    pkg_install enum4linux || true
    ;;
  alpine)
    pkg_install ca-certificates curl wget git jq unzip tar build-base pkgconf \
                python3 py3-pip py3-virtualenv pipx nmap netcat-openbsd bind-tools whois perl \
                ruby ruby-dev libpcap-dev
    warn "Alpine has no systemd: sqlmap/nuclei chain hops via systemd-run will fail closed."
    pkg_install whatweb chromium || true
    pkg_install wpscan || true
    pkg_install enum4linux || true
    ;;
  brew)
    pkg_install git curl wget jq nmap go node python@3.12 pipx ruby sqlmap
    warn "macOS has no systemd: the sandboxed sqlmap/nuclei chain executor is unavailable."
    ;;
esac

# Bun (TUI runtime)
if ! have bun; then
  section "Bun (TUI runtime)"
  if [[ "$PKG" == "brew" ]]; then
    pkg_install bun || warn "Install Bun manually: https://bun.sh"
  elif confirm "Install Bun via the official script (https://bun.sh/install)?"; then
    if (( DRY_RUN )); then
      log "[dry-run] curl -fsSL https://bun.sh/install | bash"
    else
      curl -fsSL https://bun.sh/install | bash || warn "Bun installation failed"
      export PATH="$HOME/.bun/bin:$PATH"
    fi
  fi
fi

# Ruby gems that are not always packaged
if ! have wpscan && have gem; then
  section "WPScan (gem)"
  run gem install --no-document wpscan || warn "gem install wpscan failed"
fi

# ---------------------------------------------------------------------------
# 2. Go-based recon tools
# ---------------------------------------------------------------------------
if (( SKIP_GO )); then
  section "Go tools (skipped)"
else
  section "Go tools"

  if ! have go; then
    case "$PKG" in
      apt)    pkg_install golang-go || true ;;
      dnf)    pkg_install golang || true ;;
      pacman) pkg_install go || true ;;
      apk)    pkg_install go || true ;;
      brew)   pkg_install go || true ;;
    esac
  fi

  if ! have go; then
    warn "Go is not available: skipping Go tools."
  else
    export GOBIN="$PREFIX/bin"
    run mkdir -p "$GOBIN"
    log "GOPATH=$(go env GOPATH 2>/dev/null || true)  GOBIN=$GOBIN"

    go_install() {
      local pkg="$1"; local bin="${2:-}"
      log "go install $pkg"
      if (( DRY_RUN )); then
        log "[dry-run] GOBIN=$GOBIN go install $pkg"
        return 0
      fi
      if GOBIN="$GOBIN" go install "$pkg" >/dev/null 2>&1; then
        ok "${bin:-$pkg}"
      else
        warn "failed: $pkg"
      fi
    }

    go_install "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest" subfinder
    go_install "github.com/projectdiscovery/httpx/cmd/httpx@latest" httpx
    go_install "github.com/projectdiscovery/naabu/v2/cmd/naabu@latest" naabu
    go_install "github.com/projectdiscovery/katana/cmd/katana@latest" katana
    go_install "github.com/projectdiscovery/dnsx/cmd/dnsx@latest" dnsx
    go_install "github.com/projectdiscovery/asnmap/cmd/asnmap@latest" asnmap
    go_install "github.com/projectdiscovery/uncover/cmd/uncover@latest" uncover
    go_install "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest" nuclei
    go_install "github.com/owasp-amass/amass/v4/cmd/amass@latest" amass
    go_install "github.com/tomnomnom/assetfinder@latest" assetfinder
    go_install "github.com/lc/gau/v2/cmd/gau@latest" gau
    go_install "github.com/sensepost/gowitness@latest" gowitness
    go_install "github.com/lc/subjs@latest" subjs
    go_install "github.com/d3mondev/puredns/v2@latest" puredns
    go_install "github.com/haccer/subjack@latest" subjack
    go_install "github.com/assetnote/kiterunner/cmd/kr@latest" kr
    go_install "github.com/trufflesecurity/trufflehog/v3@latest" trufflehog
    go_install "github.com/six2dez/favUp@latest" favUp
    go_install "github.com/gwen001/github-subdomains@latest" github-subdomains

    # The MCP tool run_httpx_probe invokes the ProjectDiscovery binary as
    # "httpx-pd" to avoid clashing with the Python httpx library.
    if [[ -x "$PREFIX/bin/httpx" ]] && ! have httpx-pd; then
      run ln -sf "$PREFIX/bin/httpx" "$PREFIX/bin/httpx-pd"
      ok "httpx-pd -> $PREFIX/bin/httpx"
    fi
  fi
fi

# ---------------------------------------------------------------------------
# 3. Python tools (pipx)
# ---------------------------------------------------------------------------
if (( SKIP_PIPX )); then
  section "Python tools (skipped)"
else
  section "Python tools (pipx)"

  if ! have pipx; then
    warn "pipx is not available: falling back to 'python3 -m pip install --user'."
    PIPX=""
  else
    PIPX="pipx"
  fi

  pipx_install() {
    local pkg="$1"
    log "install $pkg"
    if (( DRY_RUN )); then
      if [[ -n "$PIPX" ]]; then log "[dry-run] pipx install $pkg"; else log "[dry-run] python3 -m pip install --user $pkg"; fi
      return 0
    fi
    if [[ -n "$PIPX" ]]; then
      pipx install --force "$pkg" >/dev/null 2>&1 && { ok "$pkg"; return 0; }
      pipx upgrade "$pkg" >/dev/null 2>&1 && { ok "$pkg"; return 0; }
      warn "pipx failed for $pkg"
      return 0
    fi
    python3 -m pip install --user --upgrade "$pkg" >/dev/null 2>&1 \
      && ok "$pkg" || warn "pip failed for $pkg"
  }

  pipx_install dirsearch
  pipx_install theHarvester
  pipx_install waymore
  pipx_install dnsrecon
  pipx_install bbot
  pipx_install sqlmap
  pipx_install wafw00f
  pipx_install arjun
  pipx_install graphw00f

  if have pipx; then
    run pipx ensurepath || warn "pipx ensurepath failed (add ~/.local/bin to PATH manually)"
  fi
fi

# ---------------------------------------------------------------------------
# 4. Source-built helpers: massdns, testssl.sh, enum4linux, WhatWeb,
#    LinkFinder, cloud_enum
# ---------------------------------------------------------------------------
section "Source-built helpers"

clone_or_update() {
  local url="$1" dest="$2"
  if [[ -d "$dest/.git" ]]; then
    log "update $dest"
    run git -C "$dest" pull --ff-only >/dev/null 2>&1 || warn "git pull failed in $dest"
  elif [[ -d "$dest" ]]; then
    log "already present: $dest"
  else
    log "clone $url -> $dest"
    run git clone --depth 1 "$url" "$dest" || warn "git clone failed: $url"
  fi
}

# massdns (used by run_massdns and puredns internals)
if ! have massdns; then
  clone_or_update https://github.com/blechschmidt/massdns.git "$SHARE_DIR/massdns"
  if [[ -d "$SHARE_DIR/massdns" ]]; then
    run make -C "$SHARE_DIR/massdns" || warn "massdns build failed"
    [[ -x "$SHARE_DIR/massdns/bin/massdns" ]] && run ln -sf "$SHARE_DIR/massdns/bin/massdns" "$PREFIX/bin/massdns"
  fi
fi

# testssl.sh (invoked as the literal binary name "testssl.sh")
if ! have testssl.sh; then
  clone_or_update https://github.com/drwetter/testssl.sh.git "$SHARE_DIR/testssl.sh"
  if [[ -f "$SHARE_DIR/testssl.sh/testssl.sh" ]]; then
    run chmod +x "$SHARE_DIR/testssl.sh/testssl.sh"
    run ln -sf "$SHARE_DIR/testssl.sh/testssl.sh" "$PREFIX/bin/testssl.sh"
  fi
fi

# enum4linux (Kali ships it; Debian/Ubuntu often do not)
if ! have enum4linux; then
  if have perl && confirm "Install enum4linux from source (CiscoCXSecurity/enum4linux)?"; then
    clone_or_update https://github.com/CiscoCXSecurity/enum4linux.git "$SHARE_DIR/enum4linux"
    if [[ -f "$SHARE_DIR/enum4linux/enum4linux.pl" ]]; then
      run chmod +x "$SHARE_DIR/enum4linux/enum4linux.pl"
      if (( ! DRY_RUN )); then
        cat > "$PREFIX/bin/enum4linux" <<EOF
#!/usr/bin/env bash
exec perl "$SHARE_DIR/enum4linux/enum4linux.pl" "\$@"
EOF
        chmod +x "$PREFIX/bin/enum4linux"
      fi
      ok "enum4linux wrapper created"
    fi
  fi
fi

# WhatWeb (Ruby) when the distro package is missing
if ! have whatweb; then
  if have ruby; then
    clone_or_update https://github.com/urbanadventurer/WhatWeb.git "$SHARE_DIR/WhatWeb"
    if [[ -f "$SHARE_DIR/WhatWeb/whatweb" ]]; then
      if (( ! DRY_RUN )); then
        cat > "$PREFIX/bin/whatweb" <<EOF
#!/usr/bin/env bash
exec ruby "$SHARE_DIR/WhatWeb/whatweb" "\$@"
EOF
        chmod +x "$PREFIX/bin/whatweb"
      fi
      ok "whatweb wrapper created"
    fi
  fi
fi

# LinkFinder (plain Python script with a small dedicated venv)
if ! have linkfinder; then
  clone_or_update https://github.com/GerbenJavado/LinkFinder.git "$SHARE_DIR/LinkFinder"
  if [[ -f "$SHARE_DIR/LinkFinder/linkfinder.py" ]]; then
    if (( ! DRY_RUN )); then
      python3 -m venv "$SHARE_DIR/LinkFinder/.venv" >/dev/null 2>&1 || true
      "$SHARE_DIR/LinkFinder/.venv/bin/pip" install --quiet -r "$SHARE_DIR/LinkFinder/requirements.txt" >/dev/null 2>&1 \
        || warn "LinkFinder pip requirements failed"
      cat > "$PREFIX/bin/linkfinder" <<EOF
#!/usr/bin/env bash
exec "$SHARE_DIR/LinkFinder/.venv/bin/python" "$SHARE_DIR/LinkFinder/linkfinder.py" "\$@"
EOF
      chmod +x "$PREFIX/bin/linkfinder"
    fi
    ok "linkfinder wrapper created"
  fi
fi

# cloud_enum (plain Python script)
if ! have cloud_enum; then
  clone_or_update https://github.com/initstring/cloud_enum.git "$SHARE_DIR/cloud_enum"
  if [[ -f "$SHARE_DIR/cloud_enum/cloud_enum.py" ]]; then
    if (( ! DRY_RUN )); then
      python3 -m venv "$SHARE_DIR/cloud_enum/.venv" >/dev/null 2>&1 || true
      "$SHARE_DIR/cloud_enum/.venv/bin/pip" install --quiet requests dnspython >/dev/null 2>&1 \
        || warn "cloud_enum pip requirements failed"
      cat > "$PREFIX/bin/cloud_enum" <<EOF
#!/usr/bin/env bash
exec "$SHARE_DIR/cloud_enum/.venv/bin/python" "$SHARE_DIR/cloud_enum/cloud_enum.py" "\$@"
EOF
      chmod +x "$PREFIX/bin/cloud_enum"
    fi
    ok "cloud_enum wrapper created"
  fi
fi

# ---------------------------------------------------------------------------
# 5. Nuclei templates
# ---------------------------------------------------------------------------
section "Nuclei templates"
if have nuclei; then
  if (( DRY_RUN )); then
    log "[dry-run] nuclei -update-templates"
  else
    nuclei -update-templates >/dev/null 2>&1 && ok "templates updated" || warn "nuclei -update-templates failed"
  fi
  for d in "$HOME/nuclei-templates" "$HOME/.local/nuclei-templates" "$HOME/.config/nuclei/nuclei-templates"; do
    [[ -d "$d" ]] && log "templates: $d"
  done
else
  warn "nuclei not installed: skipping template download."
fi

# ---------------------------------------------------------------------------
# 6. Playwright Chromium (native browser tool + chain evidence screenshots)
# ---------------------------------------------------------------------------
if (( SKIP_PYTHON )); then
  section "Playwright (skipped)"
else
  section "Playwright Chromium"
  PY=""
  for candidate in "$SCRIPT_DIR/.venv2/bin/python" "$SCRIPT_DIR/backend/.venv/bin/python"; do
    [[ -x "$candidate" ]] && { PY="$candidate"; break; }
  done
  if [[ -z "$PY" ]] && have python3; then PY="python3"; fi

  if [[ -z "$PY" ]]; then
    warn "No Python interpreter found: install requirements first."
  elif ! "$PY" -c 'import playwright' >/dev/null 2>&1; then
    warn "The 'playwright' package is not installed in $PY."
    warn "Run: $PY -m pip install -r requirements.txt"
    warn "Then: $PY -m playwright install chromium"
  else
    log "using $PY"
    if [[ "$OS_FAMILY" == "macos" ]]; then
      run "$PY" -m playwright install chromium || warn "playwright install failed"
    else
      if (( DRY_RUN )); then
        log "[dry-run] ${SUDO[*]} $PY -m playwright install --with-deps chromium"
      elif [[ "$(id -u)" -eq 0 ]] || (( ASSUME_YES )); then
        "${SUDO[@]}" "$PY" -m playwright install --with-deps chromium \
          || "$PY" -m playwright install chromium \
          || warn "playwright install failed"
      else
        "$PY" -m playwright install chromium || warn "playwright install failed (run with --with-deps manually for system libraries)"
      fi
    fi
  fi
fi

# ---------------------------------------------------------------------------
# 7. Optional SecLists
# ---------------------------------------------------------------------------
if (( WITH_SECLISTS )); then
  section "SecLists"
  if [[ -d "$SECLISTS_DIR/.git" ]]; then
    log "already cloned: $SECLISTS_DIR"
  elif confirm "Clone SecLists into $SECLISTS_DIR (about 1 GB)?"; then
    run git clone --depth 1 https://github.com/danielmiessler/SecLists.git "$SECLISTS_DIR" \
      || warn "SecLists clone failed"
  fi
  if [[ -d "$SECLISTS_DIR" ]]; then
    log "export SECLISTS_DIR=\"$SECLISTS_DIR\""
    log "Hackfred's default is ~/SecLists; set SECLISTS_DIR if yours differs."
  fi
fi

# ---------------------------------------------------------------------------
# 8. Final hints
# ---------------------------------------------------------------------------
section "Done"
cat <<EOF
Add the prefix to your shell profile if it is not already there:

    export PATH="$PREFIX/bin:\$PATH"

Backend environment (pick one):

    export SECLISTS_DIR="$SECLISTS_DIR"
    export LLM_BASE_URL="http://localhost:11434/v1"
    export LLM_TOOLS_MODEL="gpt-oss:20b-16k"
    export LLM_ANALYSIS_MODEL="gpt-oss:20b-16k"
    export LLM_HUNT_MODEL="gpt-oss:20b-32k"
    export HACKFRED_PASSWORD="change-me"

Linux only: sqlmap/nuclei chain hops run through systemd-run. Verify with:

    systemd-run --user --scope true

macOS/Alpine: that sandbox is unavailable, so those specific chain hops fail
closed; every other mode (analysis, manual scan, HTTP/browser tools) works.

EOF

verify
