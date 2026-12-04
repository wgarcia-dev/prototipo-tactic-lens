param(
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9.-]*$')][string]$UbuntuHost,
    [ValidatePattern('^[a-z_][a-z0-9_-]*$')][string]$Usuario = 'tacticadmin',
    [string]$IdentityFile,
    [switch]$Reconectar
)
$ErrorActionPreference = 'Stop'
$PuertoRemoto = 18765
if (-not $UbuntuHost) { $UbuntuHost = Read-Host 'IP o nombre actual de Ubuntu (ejemplo: 192.168.0.110)' }
if ($UbuntuHost -notmatch '^[A-Za-z0-9][A-Za-z0-9.-]*$') { throw 'Direccion no valida' }
$health = Invoke-RestMethod 'http://127.0.0.1:8000/api/health' -TimeoutSec 5
if ($health.database -ne 'connected' -or $health.contrato_ingesta -ne 'tacticlens.ingesta.v2') { throw 'Inicie primero el backend compatible en loopback.' }
if (-not $Reconectar -and -not (Test-NetConnection $UbuntuHost -Port 22 -InformationLevel Quiet -WarningAction SilentlyContinue)) { throw 'No se alcanza SSH/22. Revise la IP, el hotspot y UFW.' }
$hostCheck = if ($Reconectar) { 'yes' } else { 'ask' }
$sshArgs = @('-N','-T','-o','ExitOnForwardFailure=yes','-o','ConnectTimeout=8','-o','ServerAliveInterval=15',
    '-o','ServerAliveCountMax=3','-o',"StrictHostKeyChecking=$hostCheck",'-o','HostKeyAlias=tacticlens-cowrie','-R',"127.0.0.1:${PuertoRemoto}:127.0.0.1:8000")
if ($Reconectar) {
    $sshArgs += @('-o','BatchMode=yes')
    Write-Host 'Reconexión requiere la huella ya verificada y una clave SSH disponible o cargada en el agente.'
}
if ($IdentityFile) { $sshArgs += @('-i',(Resolve-Path -LiteralPath $IdentityFile).Path) }
$sshArgs += "$Usuario@$UbuntuHost"
Write-Host "Destino del exportador: http://127.0.0.1:$PuertoRemoto/api/ingesta/eventos"
Write-Host 'Verifique la huella SSH por un canal confiable. Mantenga esta ventana abierta; Ctrl+C cierra el tunel.'
Write-Host 'En Ubuntu ejecute verificar.sh: debe confirmar que el puerto remoto escucha SOLO en 127.0.0.1.'
$delay = 5
do {
    $connection = [Diagnostics.Stopwatch]::StartNew()
    & ssh.exe @sshArgs
    if (-not $Reconectar) { break }
    if ($connection.Elapsed.TotalSeconds -ge 60) { $delay = 5 }
    Write-Host "SSH terminó. Reintento en $delay segundos. Si cambió la IP, cierre con Ctrl+C y actualice el destino."
    Start-Sleep -Seconds $delay
    $delay = [Math]::Min(30, $delay * 2)
} while ($true)
