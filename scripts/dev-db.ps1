[CmdletBinding()]
param(
    [string]$Destination = 'ai@100.119.4.113',
    [string]$IdentityFile = "$HOME/.ssh/id_ed25519_gpu1",
    [string]$KnownHostsFile = "$HOME/.ssh/known_hosts",
    [string]$HostKeyAlias = '192.168.3.21',
    [int]$LocalPort = 15447,
    [switch]$Setup
)

$ErrorActionPreference = 'Stop'
$local = Join-Path $PSScriptRoot '../.local'
$sshOptions = @('-F', 'none', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10',
    '-o', 'StrictHostKeyChecking=yes', '-o', 'IdentitiesOnly=yes',
    '-o', "HostKeyAlias=$HostKeyAlias", '-o', "UserKnownHostsFile=$KnownHostsFile",
    '-i', $IdentityFile)

if ($Setup) {
    Get-Content -Raw (Join-Path $PSScriptRoot 'dev-db.sh') |
        ssh @sshOptions $Destination 'tr -d "\r" | bash -e'
    if ($LASTEXITCODE) { throw 'Database setup failed' }
}

$binding = ssh @sshOptions $Destination 'docker port homelab-gateway-dev-db 5432/tcp'
if ($LASTEXITCODE -or $binding -notmatch '^127\.0\.0\.1:(\d+)$') { throw 'Expected one remote loopback port' }
$remotePort = $Matches[1]
if ($Setup) {
    New-Item -ItemType Directory -Force $local | Out-Null
    $credentials = @(ssh @sshOptions $Destination 'cd ~/.config/homelab-gateway && cat migrator.password runtime.password')
    if ($LASTEXITCODE -or $credentials.Count -ne 2) { throw 'Could not load development credentials' }
    $roles = @('migrator', 'runtime')
    $files = @('migration-database-url', 'database-url')
    for ($i = 0; $i -lt $roles.Count; $i++) {
        if ($credentials[$i] -cnotmatch '^[0-9a-f]{64}$') { throw 'Invalid credential format' }
        $dsn = "postgres://gateway_$($roles[$i]):$($credentials[$i])@127.0.0.1:$LocalPort/homelab_gateway_dev?sslmode=disable"
        Set-Content -LiteralPath (Join-Path $local $files[$i]) -Value $dsn -Encoding ascii
    }
    return
}
ssh @sshOptions -N -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -L "127.0.0.1:${LocalPort}:127.0.0.1:$remotePort" $Destination
exit $LASTEXITCODE
