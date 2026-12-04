param([switch]$SoloComprobar, [switch]$PrepararModelo, [string]$PgBinDirectory)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '../../..')).Path
$pythonLock = Join-Path $root 'requirements-portable.lock.txt'
$nodeLockCheck = Join-Path $PSScriptRoot 'Verificar-NodeLock.cjs'
$chromeCheck = "import puppeteer from 'puppeteer'; const browser = await puppeteer.launch({ headless: 'shell', pipe: true }); await browser.close();"

function Assert-Python([string]$Executable) {
    $check = @'
import sys
import sysconfig

if (sys.version_info[:2] not in ((3, 13), (3, 14))
        or sysconfig.get_platform() != 'win-amd64'
        or sysconfig.get_config_var('Py_GIL_DISABLED')):
    raise SystemExit('Se requiere CPython 3.13 o 3.14 para Windows x64 (ABI normal).')
print('Python', sys.version.split()[0])
'@
    & $Executable -I -c $check
    if ($LASTEXITCODE -ne 0) { throw "Python no compatible: $Executable" }
}

function Find-PgBin {
    $candidates = @($PgBinDirectory, $env:PG_BIN_DIRECTORY, (Join-Path $env:ProgramFiles 'PostgreSQL/18/bin'))
    foreach ($candidate in ($candidates | Where-Object { $_ })) {
        $valid = $true
        foreach ($name in @('psql', 'pg_dump', 'pg_restore')) {
            $tool = Join-Path $candidate "$name.exe"
            if (-not (Test-Path -LiteralPath $tool -PathType Leaf)) { $valid = $false; break }
            $version = & $tool --version
            if ($LASTEXITCODE -ne 0 -or $version -notmatch '\(PostgreSQL\) 18\.') { $valid = $false; break }
        }
        if ($valid) { return (Resolve-Path -LiteralPath $candidate).Path }
    }
    throw 'Se requieren psql, pg_dump y pg_restore de PostgreSQL 18; indique -PgBinDirectory.'
}

function Initialize-Python([string]$Executable) {
    $ready = $false
    if (-not (Test-Path -LiteralPath $Executable -PathType Leaf)) {
        if ($SoloComprobar) { throw 'Falta .venv; ejecute la preparacion completa.' }
        $basePython = (Get-Command python.exe -CommandType Application | Select-Object -First 1).Source
        Assert-Python $basePython
        & $basePython -m venv .venv
        if ($LASTEXITCODE -ne 0) { throw 'No se pudo crear .venv.' }
    } else {
        Assert-Python $Executable
        & $Executable -B -m scripts.quality.environment_check
        $ready = $LASTEXITCODE -eq 0
    }

    if (-not $ready) {
        if ($SoloComprobar) { throw 'El entorno Python difiere del lock; ejecute la preparacion completa.' }
        & $Executable -m pip --isolated install --disable-pip-version-check --only-binary=:all: --upgrade -c $pythonLock pip
        if ($LASTEXITCODE -ne 0) { throw 'No se pudo actualizar pip.' }
        & $Executable -m pip --isolated install --disable-pip-version-check --only-binary=:all: -c $pythonLock -r requirements-rag.txt
        if ($LASTEXITCODE -ne 0) { throw 'Fallo la instalacion de backend, Sigma y RAG.' }
        & $Executable -B -m scripts.quality.environment_check
        if ($LASTEXITCODE -ne 0) { throw 'La instalacion Python difiere del lock o Sigma no apunta a este clon.' }
    }

    & $Executable -m pip check
    if ($LASTEXITCODE -ne 0) { throw 'Dependencias Python incompatibles.' }
}

function Initialize-Node([string]$Directory, [switch]$Renderer) {
    Push-Location -LiteralPath (Join-Path $root $Directory)
    try {
        & node $nodeLockCheck
        if ($LASTEXITCODE -ne 0) {
            if ($SoloComprobar) { throw "Dependencias Node pendientes en $Directory." }
            & npm.cmd ci
            if ($LASTEXITCODE -ne 0) { throw "Fallo npm ci en $Directory." }
            & node $nodeLockCheck
            if ($LASTEXITCODE -ne 0) { throw "La instalacion Node difiere del lock en $Directory." }
        }
        if ($Renderer) {
            & node --input-type=module -e $chromeCheck
            if ($LASTEXITCODE -ne 0 -and -not $SoloComprobar) {
                & node node_modules/puppeteer/install.mjs
                if ($LASTEXITCODE -ne 0) { throw 'Fallo la instalacion de Chrome para Puppeteer.' }
                & node --input-type=module -e $chromeCheck
            }
            if ($LASTEXITCODE -ne 0) { throw 'Chrome no pudo iniciar para generar PDF.' }
        }
        Write-Host "Dependencias Node verificadas en $Directory."
    } finally {
        Pop-Location
    }
}

function Initialize-PrivateFiles([string]$Executable) {
    foreach ($destination in @('.env', 'frontend/.env')) {
        if (-not (Test-Path -LiteralPath $destination)) {
            Copy-Item -LiteralPath "$destination.example" -Destination $destination
            Write-Host "Creado $destination desde ejemplo, sin secretos."
        }
    }
    & $Executable -B -m scripts.transfer.private_paths
    if ($LASTEXITCODE -ne 0) { throw 'No se pudieron proteger archivos privados.' }
}

Set-Location -LiteralPath $root
foreach ($name in @('git.exe', 'node.exe', 'npm.cmd', 'ssh.exe', 'scp.exe')) {
    if (-not (Get-Command $name -ErrorAction SilentlyContinue)) { throw "Falta $name en PATH." }
}
$env:PG_BIN_DIRECTORY = Find-PgBin
& node -e "const [major, minor] = process.versions.node.split('.').map(Number); if (major < 22 || (major === 22 && minor < 13)) process.exit(1); console.log('Node', process.versions.node)"
if ($LASTEXITCODE -ne 0) { throw 'Se requiere Node 22.13 o posterior.' }

$python = Join-Path $root '.venv/Scripts/python.exe'
Initialize-Python $python
Initialize-Node 'frontend'
Initialize-Node 'backend/report_renderer' -Renderer
if (-not $SoloComprobar) { Initialize-PrivateFiles $python }

$imports = @'
import cryptography, fastapi, onnxruntime, paramiko, pgvector, psycopg, pyotp, tokenizers
from backend.api import app
from backend.detection.postgres import compile_rules

if not app.routes or not compile_rules().rules:
    raise SystemExit('No hay rutas FastAPI o reglas Sigma compiladas.')
print('FastAPI, MFA, PostgreSQL, SSH, Sigma y RAG verificados.')
'@
& $python -B -c $imports
if ($LASTEXITCODE -ne 0) { throw 'Fallo la comprobacion de componentes Python.' }

foreach ($port in @(8000, 5173)) {
    if (Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue) {
        Write-Warning "Puerto $port ocupado; el lanzador comprobara si pertenece a TacticLens."
    }
}

if ($PrepararModelo) {
    & $python -B -c "from dotenv import load_dotenv; load_dotenv('.env'); from backend.rag.embeddings import prepare_model; print(prepare_model()['revision'])"
    if ($LASTEXITCODE -ne 0) { throw 'No se pudo preparar el modelo oficial.' }
}
& $python -B -c "from dotenv import dotenv_values; from pathlib import Path; v=dotenv_values('.env'); print('Variables privadas presentes' if all(v.get(k) for k in ('DATABASE_USER','DATABASE_PASSWORD','AUTH_SECRET_KEY','AUTH_TOTP_KEYS')) else 'Configuracion privada pendiente'); p=v.get('RAG_MODEL_DIRECTORY'); print('Revise RAG_MODEL_DIRECTORY: ruta inexistente' if p and not Path(p).is_dir() else 'Ruta de modelo predeterminada o existente')"

& $python -B -m scripts.transfer.portability prerequisites
if ($LASTEXITCODE -ne 0) {
    if ($SoloComprobar) { throw 'PostgreSQL/pgvector o credenciales pendientes; consulte la guia.' }
    Write-Warning 'PostgreSQL/pgvector o credenciales pendientes. Configure .env privado y repita -SoloComprobar.'
}
Write-Host 'Preparacion local completada. No se aplicaron migraciones ni se iniciaron servicios.'
