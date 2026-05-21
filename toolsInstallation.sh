#!/usr/bin/env bash
#
# install-detection-tools.sh
# ---------------------------
# Installs a full detection engineering toolkit on Kali Linux:
#   - Sigma ecosystem: sigma-cli + all major pySigma backends (Kusto/Defender,
#     Splunk, Elasticsearch, QRadar, Microsoft 365, CrowdStrike, Sentinel One,
#     Carbon Black, OpenSearch, LogPoint, Loki, Insight IDR, Datadog)
#   - SigmAIQ (pySigma wrapper)
#   - Chainsaw (WithSecureLabs) - EVTX SIGMA scanner (Rust)
#   - Hayabusa (Yamato-Security) - EVTX timeline generator (Rust)
#   - Zircolite (wagga40) - Python EVTX SIGMA scanner
#   - DeepBlueCLI - PowerShell-based Windows log hunting
#   - EVTX tooling: evtx_dump (omerbenamram)
#   - YARA + yara-x
#   - Velociraptor client/server binary
#   - SigmaHQ rules repository (cloned)
#
# Target:  Kali Linux (rolling) — also works on Debian/Ubuntu derivatives
# Author:  Abdalla Soliman (detection engineering toolkit)
# Usage:   bash install-detection-tools.sh
#          (do NOT run with sudo — script will elevate where needed)
#
# Idempotent: safe to re-run to update tools to their latest releases.
#

set -euo pipefail

# ----------------------------------------------------------------------------
# Configuration
# ----------------------------------------------------------------------------
INSTALL_ROOT="${HOME}/detection-tools"
BIN_DIR="${INSTALL_ROOT}/bin"
RULES_DIR="${INSTALL_ROOT}/sigma-rules"
ARCH="$(uname -m)"

# Color helpers
C_RESET='\033[0m'
C_BLUE='\033[1;34m'
C_GREEN='\033[1;32m'
C_YELLOW='\033[1;33m'
C_RED='\033[1;31m'

log()  { echo -e "${C_BLUE}[*]${C_RESET} $*"; }
ok()   { echo -e "${C_GREEN}[+]${C_RESET} $*"; }
warn() { echo -e "${C_YELLOW}[!]${C_RESET} $*"; }
err()  { echo -e "${C_RED}[-]${C_RESET} $*" >&2; }

# ----------------------------------------------------------------------------
# Preflight
# ----------------------------------------------------------------------------
if [[ "${EUID}" -eq 0 ]]; then
    err "Do not run this script as root. It will use sudo where needed."
    exit 1
fi

if [[ "${ARCH}" != "x86_64" && "${ARCH}" != "aarch64" ]]; then
    err "Unsupported architecture: ${ARCH}. Script supports x86_64 and aarch64."
    exit 1
fi

log "Architecture: ${ARCH}"
log "Install root: ${INSTALL_ROOT}"

mkdir -p "${INSTALL_ROOT}" "${BIN_DIR}"

# ----------------------------------------------------------------------------
# System dependencies
# ----------------------------------------------------------------------------
log "Updating apt and installing system dependencies..."
sudo apt update -qq
sudo apt install -y \
    python3 python3-pip python3-venv pipx \
    git curl wget jq unzip tar xz-utils \
    build-essential pkg-config libssl-dev \
    yara

# Ensure pipx PATH is configured
pipx ensurepath >/dev/null 2>&1 || true
export PATH="${HOME}/.local/bin:${BIN_DIR}:${PATH}"

# ----------------------------------------------------------------------------
# Helper: fetch latest GitHub release asset URL matching a pattern
# ----------------------------------------------------------------------------
gh_latest_asset() {
    local repo="$1"
    local pattern="$2"
    curl -fsSL "https://api.github.com/repos/${repo}/releases/latest" \
        | jq -r ".assets[] | select(.name | test(\"${pattern}\")) | .browser_download_url" \
        | head -n1
}

gh_latest_tag() {
    local repo="$1"
    curl -fsSL "https://api.github.com/repos/${repo}/releases/latest" \
        | jq -r '.tag_name'
}

# ----------------------------------------------------------------------------
# 1. Sigma ecosystem (pipx-isolated)
# ----------------------------------------------------------------------------
log "Installing sigma-cli via pipx..."
pipx install --force sigma-cli

log "Injecting pySigma backends into sigma-cli environment..."
# Core backends covering the major SIEM/EDR query languages
SIGMA_BACKENDS=(
    pysigma-backend-kusto         # Microsoft Sentinel / Defender XDR / Log Analytics
    pysigma-backend-splunk        # Splunk SPL
    pysigma-backend-elasticsearch # ES|QL, EQL, Lucene
    pysigma-backend-opensearch    # OpenSearch
    pysigma-backend-qradar-aql    # QRadar AQL
    pysigma-backend-microsoft365defender # M365D legacy backend
    pysigma-backend-crowdstrike   # Falcon
    pysigma-backend-sentinelone   # SentinelOne
    pysigma-backend-carbonblack   # VMware Carbon Black
    pysigma-backend-insightidr    # Rapid7 InsightIDR
    pysigma-backend-loki          # Grafana Loki / LogQL
    pysigma-backend-logpoint      # Logpoint
    pysigma-backend-datadog       # Datadog
    pysigma-pipeline-sysmon       # Sysmon normalization
    pysigma-pipeline-windows      # Windows log normalization
)

for backend in "${SIGMA_BACKENDS[@]}"; do
    if pipx inject sigma-cli "${backend}" 2>/dev/null; then
        ok "  injected: ${backend}"
    else
        warn "  skipped (not on PyPI or install error): ${backend}"
    fi
done

# SigmAIQ — pySigma wrapper for one-shot conversions
log "Installing SigmAIQ via pipx..."
pipx install --force sigmaiq || warn "SigmAIQ install failed (non-fatal)"

ok "Sigma ecosystem installed. Test with: sigma-cli plugin list"

# ----------------------------------------------------------------------------
# 2. Chainsaw (WithSecureLabs)
# ----------------------------------------------------------------------------
log "Installing Chainsaw (latest release)..."
case "${ARCH}" in
    x86_64)  CHAINSAW_PATTERN='chainsaw_x86_64-unknown-linux-gnu.tar.gz' ;;
    aarch64) CHAINSAW_PATTERN='chainsaw_aarch64-unknown-linux-gnu.tar.gz' ;;
esac

CHAINSAW_URL=$(gh_latest_asset "WithSecureLabs/chainsaw" "${CHAINSAW_PATTERN}")
if [[ -n "${CHAINSAW_URL}" ]]; then
    tmpdir=$(mktemp -d)
    curl -fsSL "${CHAINSAW_URL}" -o "${tmpdir}/chainsaw.tar.gz"
    tar -xzf "${tmpdir}/chainsaw.tar.gz" -C "${tmpdir}"
    find "${tmpdir}" -type f -name chainsaw -exec cp {} "${BIN_DIR}/chainsaw" \;
    chmod +x "${BIN_DIR}/chainsaw"
    rm -rf "${tmpdir}"
    ok "Chainsaw installed at ${BIN_DIR}/chainsaw"
else
    warn "Chainsaw release asset not found — skipping"
fi

# ----------------------------------------------------------------------------
# 3. Hayabusa (Yamato-Security)
# ----------------------------------------------------------------------------
log "Installing Hayabusa (latest release)..."
case "${ARCH}" in
    x86_64)  HAYABUSA_PATTERN='hayabusa-.*-lin-x64-gnu.zip' ;;
    aarch64) HAYABUSA_PATTERN='hayabusa-.*-lin-aarch64-gnu.zip' ;;
esac

HAYABUSA_URL=$(gh_latest_asset "Yamato-Security/hayabusa" "${HAYABUSA_PATTERN}")
if [[ -n "${HAYABUSA_URL}" ]]; then
    tmpdir=$(mktemp -d)
    curl -fsSL "${HAYABUSA_URL}" -o "${tmpdir}/hayabusa.zip"
    unzip -q "${tmpdir}/hayabusa.zip" -d "${tmpdir}/hayabusa"
    # Hayabusa zip contains the binary plus rules — install to its own dir
    HAYABUSA_HOME="${INSTALL_ROOT}/hayabusa"
    rm -rf "${HAYABUSA_HOME}"
    mkdir -p "${HAYABUSA_HOME}"
    cp -r "${tmpdir}/hayabusa"/* "${HAYABUSA_HOME}/"
    # Symlink the binary into BIN_DIR with a stable name
    HAYABUSA_BIN=$(find "${HAYABUSA_HOME}" -maxdepth 1 -type f -name 'hayabusa-*-lin*' | head -n1)
    if [[ -n "${HAYABUSA_BIN}" ]]; then
        chmod +x "${HAYABUSA_BIN}"
        ln -sf "${HAYABUSA_BIN}" "${BIN_DIR}/hayabusa"
        ok "Hayabusa installed at ${HAYABUSA_HOME}, symlink ${BIN_DIR}/hayabusa"
    fi
    rm -rf "${tmpdir}"
else
    warn "Hayabusa release asset not found — skipping"
fi

# ----------------------------------------------------------------------------
# 4. Zircolite (wagga40) — Python tool, install from source
# ----------------------------------------------------------------------------
log "Installing Zircolite (latest from GitHub)..."
ZIRCOLITE_DIR="${INSTALL_ROOT}/Zircolite"
if [[ -d "${ZIRCOLITE_DIR}/.git" ]]; then
    git -C "${ZIRCOLITE_DIR}" pull --quiet
else
    rm -rf "${ZIRCOLITE_DIR}"
    git clone --depth 1 https://github.com/wagga40/Zircolite.git "${ZIRCOLITE_DIR}"
fi

# Zircolite uses its own venv to avoid contaminating system Python
python3 -m venv "${ZIRCOLITE_DIR}/venv"
# shellcheck disable=SC1091
source "${ZIRCOLITE_DIR}/venv/bin/activate"
pip install --quiet --upgrade pip
pip install --quiet -r "${ZIRCOLITE_DIR}/requirements.txt" || \
    warn "Zircolite requirements install had issues — check manually"
deactivate

# Wrapper script so `zircolite` is on PATH
cat > "${BIN_DIR}/zircolite" <<EOF
#!/usr/bin/env bash
source "${ZIRCOLITE_DIR}/venv/bin/activate"
exec python "${ZIRCOLITE_DIR}/zircolite.py" "\$@"
EOF
chmod +x "${BIN_DIR}/zircolite"
ok "Zircolite installed (wrapper at ${BIN_DIR}/zircolite)"

# ----------------------------------------------------------------------------
# 5. DeepBlueCLI (SANS) — PowerShell, runs under pwsh
# ----------------------------------------------------------------------------
log "Installing DeepBlueCLI..."
if ! command -v pwsh >/dev/null 2>&1; then
    warn "PowerShell (pwsh) not found. Installing from Microsoft repo..."
    # Kali doesn't ship pwsh; install via the .deb from Microsoft
    PWSH_DEB="/tmp/powershell.deb"
    PWSH_URL=$(curl -fsSL https://api.github.com/repos/PowerShell/PowerShell/releases/latest \
        | jq -r '.assets[] | select(.name | test("powershell_.*deb_amd64.deb")) | .browser_download_url' \
        | head -n1)
    if [[ -n "${PWSH_URL}" ]]; then
        curl -fsSL "${PWSH_URL}" -o "${PWSH_DEB}"
        sudo dpkg -i "${PWSH_DEB}" || sudo apt-get install -f -y
        rm -f "${PWSH_DEB}"
    else
        warn "Could not locate pwsh .deb — install manually if needed"
    fi
fi

DEEPBLUE_DIR="${INSTALL_ROOT}/DeepBlueCLI"
if [[ -d "${DEEPBLUE_DIR}/.git" ]]; then
    git -C "${DEEPBLUE_DIR}" pull --quiet
else
    rm -rf "${DEEPBLUE_DIR}"
    git clone --depth 1 https://github.com/sans-blue-team/DeepBlueCLI.git "${DEEPBLUE_DIR}"
fi

cat > "${BIN_DIR}/deepblue" <<EOF
#!/usr/bin/env bash
exec pwsh -File "${DEEPBLUE_DIR}/DeepBlue.ps1" "\$@"
EOF
chmod +x "${BIN_DIR}/deepblue"
ok "DeepBlueCLI installed (wrapper at ${BIN_DIR}/deepblue)"

# ----------------------------------------------------------------------------
# 6. evtx_dump (omerbenamram) — fast EVTX -> JSON/XML
# ----------------------------------------------------------------------------
log "Installing evtx_dump..."
case "${ARCH}" in
    x86_64)  EVTX_PATTERN='evtx_dump-v.*-x86_64-unknown-linux-gnu' ;;
    aarch64) EVTX_PATTERN='evtx_dump-v.*-aarch64-unknown-linux-gnu' ;;
esac
EVTX_URL=$(gh_latest_asset "omerbenamram/evtx" "${EVTX_PATTERN}")
if [[ -n "${EVTX_URL}" ]]; then
    curl -fsSL "${EVTX_URL}" -o "${BIN_DIR}/evtx_dump"
    chmod +x "${BIN_DIR}/evtx_dump"
    ok "evtx_dump installed at ${BIN_DIR}/evtx_dump"
else
    warn "evtx_dump release asset not found — skipping"
fi

# ----------------------------------------------------------------------------
# 7. YARA-X (VirusTotal) — modern YARA reimplementation
# ----------------------------------------------------------------------------
log "Installing yara-x..."
case "${ARCH}" in
    x86_64)  YARAX_PATTERN='yara-x-v.*-x86_64-unknown-linux-gnu.gz' ;;
    aarch64) YARAX_PATTERN='yara-x-v.*-aarch64-unknown-linux-gnu.gz' ;;
esac
YARAX_URL=$(gh_latest_asset "VirusTotal/yara-x" "${YARAX_PATTERN}")
if [[ -n "${YARAX_URL}" ]]; then
    tmpdir=$(mktemp -d)
    curl -fsSL "${YARAX_URL}" -o "${tmpdir}/yara-x.gz"
    gunzip -c "${tmpdir}/yara-x.gz" > "${BIN_DIR}/yr"
    chmod +x "${BIN_DIR}/yr"
    rm -rf "${tmpdir}"
    ok "yara-x installed at ${BIN_DIR}/yr (yara classic from apt: yara)"
else
    warn "yara-x release asset not found — falling back to classic yara only"
fi

# ----------------------------------------------------------------------------
# 8. Velociraptor (client/server single binary)
# ----------------------------------------------------------------------------
log "Installing Velociraptor..."
case "${ARCH}" in
    x86_64)  VELO_PATTERN='velociraptor-v.*-linux-amd64$' ;;
    aarch64) VELO_PATTERN='velociraptor-v.*-linux-arm64$' ;;
esac
VELO_URL=$(gh_latest_asset "Velocidex/velociraptor" "${VELO_PATTERN}")
if [[ -n "${VELO_URL}" ]]; then
    curl -fsSL "${VELO_URL}" -o "${BIN_DIR}/velociraptor"
    chmod +x "${BIN_DIR}/velociraptor"
    ok "Velociraptor installed at ${BIN_DIR}/velociraptor"
else
    warn "Velociraptor release asset not found — skipping"
fi

# ----------------------------------------------------------------------------
# 9. SigmaHQ rules repository
# ----------------------------------------------------------------------------
log "Cloning/updating SigmaHQ rules..."
if [[ -d "${RULES_DIR}/.git" ]]; then
    git -C "${RULES_DIR}" pull --quiet
    ok "SigmaHQ rules updated at ${RULES_DIR}"
else
    rm -rf "${RULES_DIR}"
    git clone --depth 1 https://github.com/SigmaHQ/sigma.git "${RULES_DIR}"
    ok "SigmaHQ rules cloned to ${RULES_DIR}"
fi

# ----------------------------------------------------------------------------
# 10. PATH setup (idempotent)
# ----------------------------------------------------------------------------
SHELL_RC="${HOME}/.zshrc"
[[ -f "${HOME}/.bashrc" && ! -f "${SHELL_RC}" ]] && SHELL_RC="${HOME}/.bashrc"

PATH_LINE="export PATH=\"\${HOME}/detection-tools/bin:\${HOME}/.local/bin:\${PATH}\""
SIGMA_RULES_LINE="export SIGMA_RULES=\"${RULES_DIR}\""

if ! grep -qF "detection-tools/bin" "${SHELL_RC}" 2>/dev/null; then
    {
        echo ""
        echo "# Detection engineering toolkit"
        echo "${PATH_LINE}"
        echo "${SIGMA_RULES_LINE}"
    } >> "${SHELL_RC}"
    ok "Added PATH + SIGMA_RULES to ${SHELL_RC}"
else
    ok "PATH already configured in ${SHELL_RC}"
fi

# ----------------------------------------------------------------------------
# Summary
# ----------------------------------------------------------------------------
echo ""
echo -e "${C_GREEN}=================================================================${C_RESET}"
echo -e "${C_GREEN} Detection engineering toolkit installed${C_RESET}"
echo -e "${C_GREEN}=================================================================${C_RESET}"
echo ""
echo "Installed components:"
echo "  - sigma-cli + pySigma backends (Kusto, Splunk, ES, QRadar, M365D, etc.)"
echo "  - SigmAIQ (pySigma wrapper)"
echo "  - Chainsaw      : ${BIN_DIR}/chainsaw"
echo "  - Hayabusa      : ${BIN_DIR}/hayabusa"
echo "  - Zircolite     : ${BIN_DIR}/zircolite"
echo "  - DeepBlueCLI   : ${BIN_DIR}/deepblue (requires pwsh)"
echo "  - evtx_dump     : ${BIN_DIR}/evtx_dump"
echo "  - yara-x        : ${BIN_DIR}/yr"
echo "  - yara (classic): /usr/bin/yara"
echo "  - Velociraptor  : ${BIN_DIR}/velociraptor"
echo "  - SigmaHQ rules : ${RULES_DIR}  (\$SIGMA_RULES)"
echo ""
echo "Next steps:"
echo "  1. Reload your shell:    source ${SHELL_RC}"
echo "  2. Verify Sigma plugins: sigma-cli plugin list"
echo "  3. Test KQL conversion:  sigma-cli convert -t kusto -p sentinelasim \\"
echo "                              \$SIGMA_RULES/rules/windows/process_creation/"
echo "  4. Update later:         re-run this script anytime"
echo ""
