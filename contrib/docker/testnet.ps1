<#
.SYNOPSIS
  A test network of five Nothings nodes in Docker. See TESTNET.md.

.EXAMPLE
  .\testnet.ps1 up                 # build the Linux node, start five nodes
  .\testnet.ps1 status             # height, peers and balance of every node
  .\testnet.ps1 pay node1 node5 2.5
  .\testnet.ps1 cut node5          # take node5 off the network; heal node5 brings it back
  .\testnet.ps1 logs node3
  .\testnet.ps1 down               # stop (keeps the chains); reset also deletes them
#>
param(
    [Parameter(Position = 0)][ValidateSet("up", "down", "reset", "status", "logs", "pay", "cut", "heal", "exec", "load", "watch")][string]$Command = "status",
    [Parameter(Position = 1, ValueFromRemainingArguments = $true)][string[]]$Rest = @()
)
# Not "Stop": Windows PowerShell 5.1 would treat the progress that cargo and docker print on
# stderr as a failure. Native commands are checked through $LASTEXITCODE instead.
$ErrorActionPreference = "Continue"
$here = $PSScriptRoot
$repo = (Resolve-Path (Join-Path $here "..\..") -ErrorAction Stop).Path
$compose = Join-Path $here "compose.yaml"
$nodes = "node1", "node2", "node3", "node4", "node5"
$network = "nothings-testnet_testnet"

function Invoke-Compose {
    & docker compose -f $compose @args
    if ($LASTEXITCODE -ne 0) { throw "docker compose $($args -join ' ') failed" }
}
function Invoke-Node([string]$Node, [string[]]$NodeArgs) {
    & docker compose -f $compose exec -T $Node nothings @NodeArgs
}
function Get-Container([string]$Node) {
    $id = & docker compose -f $compose ps -q $Node
    if (-not $id) { throw "$Node is not running (.\testnet.ps1 up)" }
    return $id
}

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { throw "Docker is not installed or not on PATH (install Docker Desktop)" }

switch ($Command) {
    "up" {
        Write-Host "Building the Linux node..."
        & cargo build --release --no-default-features --bin nothings --target x86_64-unknown-linux-musl --manifest-path (Join-Path $repo "Cargo.toml")
        if ($LASTEXITCODE -ne 0) { throw "cargo build failed (rustup target add x86_64-unknown-linux-musl?)" }
        New-Item -ItemType Directory -Force (Join-Path $here "bin") -ErrorAction Stop | Out-Null
        Copy-Item (Join-Path $repo "target\x86_64-unknown-linux-musl\release\nothings") (Join-Path $here "bin\nothings") -Force -ErrorAction Stop
        Invoke-Compose up -d --build
        Write-Host "Started. Give it a few seconds, then: .\testnet.ps1 status"
    }
    "down" { Invoke-Compose down }
    "reset" { Invoke-Compose down -v; Write-Host "Stopped; the five chains and wallets are deleted." }
    "logs" { if ($Rest.Count) { Invoke-Compose logs -f --tail 50 $Rest[0] } else { Invoke-Compose logs -f --tail 20 } }
    "status" {
        foreach ($n in $nodes) {
            Write-Host "== $n" -ForegroundColor Cyan
            Invoke-Node $n @("status")
        }
    }
    "pay" {
        if ($Rest.Count -lt 3) { throw "usage: .\testnet.ps1 pay FROM TO AMOUNT   (for example: pay node1 node5 2.5)" }
        $to = (Invoke-Node $Rest[1] @("wallet", "address") | Select-Object -First 1).Trim()
        if (-not $to) { throw "cannot read the address of $($Rest[1])" }
        Invoke-Node $Rest[0] @("send", $to, $Rest[2], "--yes")
    }
    "cut" {
        if (-not $Rest.Count) { throw "usage: .\testnet.ps1 cut NODE" }
        & docker network disconnect $network (Get-Container $Rest[0])
        Write-Host "$($Rest[0]) is off the network; .\testnet.ps1 heal $($Rest[0]) brings it back."
    }
    "heal" {
        if (-not $Rest.Count) { throw "usage: .\testnet.ps1 heal NODE" }
        $ip = "172.28.0.1" + $Rest[0].Substring(4)
        & docker network connect --ip $ip $network (Get-Container $Rest[0])
        Write-Host "$($Rest[0]) is back at $ip; it reconnects to its peers by itself."
    }
    "load" {
        $count = if ($Rest.Count) { $Rest[0] } else { "2000" }
        $addresses = foreach ($n in $nodes) { (Invoke-Node $n @("wallet", "address") | Select-Object -First 1).Trim() }
        # Both miners at once, each paying every node in turn.
        $jobs = foreach ($from in "node1", "node3") {
            Start-Job -ArgumentList $compose, $from, $count, $addresses -ScriptBlock {
                param($compose, $from, $count, $addresses)
                $out = & docker compose -f $compose exec -T $from nothings flood $count @addresses 2>&1
                "${from}: $($out -join ' ')"
            }
        }
        $jobs | Wait-Job | Receive-Job
        $jobs | Remove-Job
        & $PSCommandPath watch 12
    }
    "watch" {
        $rounds = if ($Rest.Count) { [int]$Rest[0] } else { 1000 }
        for ($i = 0; $i -lt $rounds; $i++) {
            $line = foreach ($n in $nodes) {
                $s = Invoke-Node $n @("status") | Out-String
                $h = if ($s -match "height\s+(\d+)") { $Matches[1] } else { "?" }
                $m = if ($s -match "mempool\s+(\d+)") { $Matches[1] } else { "?" }
                $p = if ($s -match "peers\s+(\d+)") { $Matches[1] } else { "?" }
                "{0}: h {1} pool {2} peers {3}" -f $n, $h, $m, $p
            }
            "{0}  {1}" -f (Get-Date -Format "HH:mm:ss"), ($line -join " | ")
            if ($i + 1 -lt $rounds) { Start-Sleep 5 }
        }
    }
    "exec" {
        if ($Rest.Count -lt 2) { throw "usage: .\testnet.ps1 exec NODE COMMAND...   (for example: exec node2 peers)" }
        Invoke-Node $Rest[0] ($Rest | Select-Object -Skip 1)
    }
}
