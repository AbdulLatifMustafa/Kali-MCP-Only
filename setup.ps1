# One-click Windows setup script for Kali-MCP-Only (v2.3.0)
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

Write-Host "=== Kali-MCP-Only Setup ===" -ForegroundColor Cyan

# 1. Check Python
if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
    throw "Python 3.10+ is required and must be on PATH."
}
$pyVer = python --version
Write-Host "[+] Found $pyVer" -ForegroundColor Green

# 2. Check VirtualBox VBoxManage
$vboxDefault = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
$vboxCmd = Get-Command VBoxManage -ErrorAction SilentlyContinue
if ($vboxCmd) {
    $vboxPath = $vboxCmd.Source
    Write-Host "[+] Found VBoxManage: $vboxPath" -ForegroundColor Green
} elseif (Test-Path $vboxDefault) {
    $vboxPath = $vboxDefault
    Write-Host "[+] Found VBoxManage: $vboxPath" -ForegroundColor Green
} else {
    Write-Warning "VBoxManage not found at default path. Update vboxmanage_path in config\config.json manually."
    $vboxPath = $vboxDefault
}

# 3. Create isolated .venv and install minimal dependencies
if (-not (Test-Path ".venv\Scripts\python.exe")) {
    Write-Host "[*] Creating virtual environment (.venv)..." -ForegroundColor Yellow
    python -m venv .venv
}
Write-Host "[*] Installing dependencies from requirements.txt..." -ForegroundColor Yellow
& ".\.venv\Scripts\python.exe" -m pip install --upgrade pip | Out-Null
& ".\.venv\Scripts\python.exe" -m pip install -r requirements.txt

# 4. Initialize config/config.json from template if missing
if (-not (Test-Path "config\config.json")) {
    $vmName = Read-Host "Enter your VirtualBox Kali VM name [Kali-Linux-VM]"
    if ([string]::IsNullOrWhiteSpace($vmName)) { $vmName = "Kali-Linux-VM" }
    $guestUser = Read-Host "Enter your Kali guest username [kali]"
    if ([string]::IsNullOrWhiteSpace($guestUser)) { $guestUser = "kali" }

    $cfg = Get-Content "config\config.example.json" -Raw | ConvertFrom-Json
    $cfg.vm_name = $vmName
    $cfg.vboxmanage_path = $vboxPath
    $cfg.guest_username = $guestUser
    $cfg.guest_xauthority = "/home/$guestUser/.Xauthority"
    $cfg | ConvertTo-Json -Depth 4 | Set-Content -Path "config\config.json" -Encoding UTF8
    Write-Host "[+] Created config\config.json (ignored by Git)." -ForegroundColor Green
} else {
    Write-Host "[=] config\config.json already exists; leaving untouched." -ForegroundColor DarkGray
}

# 5. Initialize config/scope.json from template if missing
if (-not (Test-Path "config\scope.json")) {
    Copy-Item "config\scope.example.json" "config\scope.json"
    Write-Host "[+] Created config\scope.json (local loopback lab scope; ignored by Git)." -ForegroundColor Green
}

# 6. Ensure Ed25519 signing keypair exists inside data/keys/
$env:PYTHONPATH = "$PSScriptRoot\src"
& ".\.venv\Scripts\python.exe" -c "from kali_computer_use.evidence.signer import ensure_ed25519_keypair; ensure_ed25519_keypair('data/keys'); print('[+] Ed25519 keypair ready under data/keys/')"

# 7. Run quick test suite
Write-Host "[*] Running unit tests..." -ForegroundColor Yellow
& ".\.venv\Scripts\pytest.exe" -q

Write-Host ""
Write-Host "Setup complete! Next steps:" -ForegroundColor Green
Write-Host "  1. Set your VM password securely in env var: `$env:KCU_GUEST_PASSWORD = '<your_password>'"
Write-Host "  2. (Optional) Sign scope.json by setting `$env:KCU_SCOPE_SECRET"
Write-Host "  3. Double-click start_mcp_server.cmd for the live Monitor & CLI"
Write-Host "  4. Copy a config from examples\mcp-configs\ into your AI client"
