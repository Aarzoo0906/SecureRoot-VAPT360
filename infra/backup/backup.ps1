<#
.SYNOPSIS
  SecureRoot VAPT360 - logical database backup (read-only on the source). Windows PowerShell 5.1+ equivalent of
  infra/backup/backup.sh; produces the same directory layout, so restore-rehearsal.sh works on its output.

.DESCRIPTION
  One directory per run: <BackupDir>\vapt360-backup-<db>-<UTC yyyymmddThhmmssZ>\
    db.dump               pg_dump custom format (-Fc)
    roles.sql             pg_dumpall --roles-only --no-role-passwords (NO passwords)
    counts.tsv            <schema.table> TAB <rows>, counted from db.dump itself
    roles-attributes.tsv  role attributes at backup time
    backup.meta           key=value metadata (database, time, server version, system identifier, Alembic revision,
                          public/RLS table counts, encryption)
    SHA256SUMS            sha256sum-compatible manifest (lower-case hex, two spaces, LF line endings)
  Written to "<dir>.partial" and renamed only after every step succeeded; on failure the partial directory is
  removed and the script exits 1. Afterwards old runs are pruned (never the one just written).

  The source is only read: psql / pg_dumpall run with default_transaction_read_only=on and pg_dump uses its own
  read-only snapshot. Binary output is copied byte-for-byte through process streams (never through the
  PowerShell pipeline, which would re-encode it).

  Configuration: parameters, or the same environment variables as backup.sh (VAPT360_BACKUP_DIR, VAPT360_DB_NAME,
  VAPT360_DB_USER, VAPT360_PG_CONTAINER, VAPT360_PG_PASSWORD_FILE_IN_CONTAINER, VAPT360_BACKUP_KEEP_COUNT,
  VAPT360_BACKUP_KEEP_DAYS, VAPT360_BACKUP_AGE_RECIPIENTS_FILE, VAPT360_BACKUP_GPG_RECIPIENT).
  Host mode (no container) uses pg_dump/pg_dumpall/pg_restore/psql from PATH with libpq variables
  (PGHOST, PGPORT, PGPASSFILE). See docs/backup-restore.md.

.EXAMPLE
  .\backup.ps1 -BackupDir D:\vapt360-backups -Database vapt360 -DbUser vapt360_owner -Container vapt360-prod-postgres-1
#>
[CmdletBinding()]
param(
    [string]$BackupDir = $env:VAPT360_BACKUP_DIR,
    [string]$Database = $env:VAPT360_DB_NAME,
    [string]$DbUser = $env:VAPT360_DB_USER,
    [string]$Container = $env:VAPT360_PG_CONTAINER,
    [string]$ContainerPasswordFile = $(if ($env:VAPT360_PG_PASSWORD_FILE_IN_CONTAINER) { $env:VAPT360_PG_PASSWORD_FILE_IN_CONTAINER } else { '/run/secrets/postgres_password' }),
    [int]$KeepCount = $(if ($env:VAPT360_BACKUP_KEEP_COUNT) { [int]$env:VAPT360_BACKUP_KEEP_COUNT } else { 14 }),
    [int]$KeepDays = $(if ($env:VAPT360_BACKUP_KEEP_DAYS) { [int]$env:VAPT360_BACKUP_KEEP_DAYS } else { 35 }),
    [string]$AgeRecipientsFile = $env:VAPT360_BACKUP_AGE_RECIPIENTS_FILE,
    [string]$GpgRecipient = $env:VAPT360_BACKUP_GPG_RECIPIENT
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$ReadOnlyOpts = '-c default_transaction_read_only=on'

function Fail([string]$Message) { throw "backup: ERROR: $Message" }
function Write-Log([string]$Message) { [Console]::Error.WriteLine("backup: $Message") }

function Write-TextLF([string]$Path, [string[]]$Lines) {
    $text = ($Lines -join "`n")
    if ($Lines.Count -gt 0) { $text += "`n" }
    [System.IO.File]::WriteAllText($Path, $text, $Utf8NoBom)
}

function Get-ToolCommand([string[]]$ToolArgs) {
    # Returns @(FileName, ArgumentList[]) for a PostgreSQL client tool, run in the container or on the host.
    if ($Container) {
        $wrapper = 'if [ -r "$1" ]; then PGPASSWORD="$(cat "$1")"; export PGPASSWORD; fi; shift; exec "$@"'
        return @('docker', (@('exec', '-i', '-e', "PGOPTIONS=$ReadOnlyOpts", $Container, 'sh', '-c', $wrapper, 'sh', $ContainerPasswordFile) + $ToolArgs))
    }
    return @($ToolArgs[0], ($ToolArgs | Select-Object -Skip 1))
}

function ConvertTo-ArgString([string[]]$ArgList) {
    # Windows command-line quoting (CommandLineToArgvW rules) for ProcessStartInfo.Arguments.
    ($ArgList | ForEach-Object {
        if ($_ -eq '') { '""' }
        elseif ($_ -notmatch '[\s"]') { $_ }
        else {
            $s = $_ -replace '(\\*)"', '$1$1\"'
            $s = $s -replace '(\\+)$', '$1$1'
            '"' + $s + '"'
        }
    }) -join ' '
}

function New-Process([string]$FileName, [string]$Arguments) {
    # $Arguments is the raw Windows command line (build it with ConvertTo-ArgString).
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FileName
    $psi.Arguments = $Arguments
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardInput = $false
    $psi.RedirectStandardError = $false   # inherits the console: no deadlock, errors stay visible
    if (-not $Container) { $psi.EnvironmentVariables['PGOPTIONS'] = $ReadOnlyOpts }
    return [System.Diagnostics.Process]::Start($psi)
}

function Invoke-ToolToFile([string[]]$ToolArgs, [string]$OutFile) {
    # Byte-exact stdout -> file.
    $cmd = Get-ToolCommand $ToolArgs
    $p = New-Process $cmd[0] (ConvertTo-ArgString $cmd[1])
    $fs = [System.IO.File]::Open($OutFile, 'CreateNew', 'Write', 'None')
    try { $p.StandardOutput.BaseStream.CopyTo($fs) } finally { $fs.Dispose() }
    $p.WaitForExit()
    if ($p.ExitCode -ne 0) { Fail "$($ToolArgs[0]) exited with $($p.ExitCode)" }
}

function Invoke-Query([string]$Sql, [string]$Separator = '|') {
    $cmd = Get-ToolCommand @('psql', '-X', '-w', '-At', '-F', $Separator, '-v', 'ON_ERROR_STOP=1', '-U', $DbUser, '-d', $Database, '-c', $Sql)
    $p = New-Process $cmd[0] (ConvertTo-ArgString $cmd[1])
    $out = $p.StandardOutput.ReadToEnd()
    $p.WaitForExit()
    if ($p.ExitCode -ne 0) { Fail "psql exited with $($p.ExitCode)" }
    return @($out -split "`r?`n" | Where-Object { $_ -ne '' })
}

function Get-DumpCounts([string]$DumpFile) {
    # pg_restore --data-only to stdout, counting COPY rows per table. In container mode the dump is fed through
    # cmd.exe's stdin redirection (binary safe) so no PowerShell thread has to write to the process.
    if ($Container) {
        $inner = ConvertTo-ArgString @('docker', 'exec', '-i', $Container, 'pg_restore', '--data-only', '--file=-')
        # cmd /s /c "<inner> < "<file>"": /s strips only the outermost quotes. Not built with ConvertTo-ArgString,
        # because cmd.exe does not understand backslash-escaped quotes.
        $p = New-Process 'cmd.exe' ('/d /s /c "' + $inner + ' < "' + $DumpFile + '""')
    } else {
        $p = New-Process 'pg_restore' (ConvertTo-ArgString @('--data-only', '--file=-', $DumpFile))
    }
    $counts = New-Object System.Collections.Generic.List[string]
    $table = $null; $n = 0
    $reader = New-Object System.IO.StreamReader($p.StandardOutput.BaseStream, $Utf8NoBom)
    while ($null -ne ($line = $reader.ReadLine())) {
        if ($null -eq $table) {
            if ($line -match '^COPY (\S+) .* FROM stdin;$') { $table = $Matches[1]; $n = 0 }
        } elseif ($line -eq '\.') {
            $counts.Add("$table`t$n"); $table = $null
        } else { $n++ }
    }
    $p.WaitForExit()
    if ($p.ExitCode -ne 0) { Fail "pg_restore (counting) exited with $($p.ExitCode)" }
    return @($counts | Sort-Object -CaseSensitive)
}

# --- validation ----------------------------------------------------------------------------------------------
if (-not $BackupDir) { Fail 'VAPT360_BACKUP_DIR / -BackupDir is not set' }
if (-not $Database) { Fail 'VAPT360_DB_NAME / -Database is not set' }
if (-not $DbUser) { Fail 'VAPT360_DB_USER / -DbUser is not set' }
if ($Database -notmatch '^[A-Za-z0-9_]+$') { Fail 'database name may contain only letters, digits and _' }
if ($KeepCount -lt 1) { Fail 'KeepCount must be >= 1' }
if ($KeepDays -lt 1) { Fail 'KeepDays must be >= 1' }
if ($Container) {
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { Fail 'docker not found' }
    $running = (& docker inspect --format '{{.State.Running}}' $Container 2>$null)
    if ($running -ne 'true') { Fail "container $Container is not running" }
} else {
    foreach ($t in 'pg_dump', 'pg_dumpall', 'pg_restore', 'psql') {
        if (-not (Get-Command $t -ErrorAction SilentlyContinue)) { Fail "$t not found on PATH" }
    }
}
if ($AgeRecipientsFile) {
    if (-not (Get-Command age -ErrorAction SilentlyContinue)) { Fail 'age recipients file set but age is not installed' }
    if (-not (Test-Path -LiteralPath $AgeRecipientsFile)) { Fail 'age recipients file not found' }
} elseif ($GpgRecipient) {
    if (-not (Get-Command gpg -ErrorAction SilentlyContinue)) { Fail 'gpg recipient set but gpg is not installed' }
}

if (-not (Test-Path -LiteralPath $BackupDir)) { New-Item -ItemType Directory -Path $BackupDir | Out-Null }
$ts = (Get-Date).ToUniversalTime().ToString("yyyyMMdd'T'HHmmss'Z'")
$name = "vapt360-backup-$Database-$ts"
$final = Join-Path $BackupDir $name
$work = "$final.partial"
if ((Test-Path -LiteralPath $final) -or (Test-Path -LiteralPath $work)) { Fail "$final already exists" }
New-Item -ItemType Directory -Path $work | Out-Null

$success = $false
try {
    Write-Log "backing up database $Database into $final"

    # --- metadata (read-only) --------------------------------------------------------------------------------
    $serverVersion = (Invoke-Query 'SHOW server_version')[0]
    try { $sysid = (Invoke-Query 'SELECT system_identifier FROM pg_control_system()')[0] } catch { $sysid = 'unknown' }
    $alembic = (Invoke-Query "SELECT CASE WHEN to_regclass('public.alembic_version') IS NULL THEN 'none' ELSE (SELECT coalesce(string_agg(version_num, ',' ORDER BY version_num), 'none') FROM public.alembic_version) END")[0]
    $publicTables = (Invoke-Query "SELECT count(*) FROM pg_tables WHERE schemaname = 'public'")[0]
    $rlsTables = (Invoke-Query "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public' AND c.relkind IN ('r','p') AND c.relrowsecurity")[0]
    $roles = Invoke-Query "SELECT rolname, rolsuper, rolinherit, rolcreaterole, rolcreatedb, rolcanlogin, rolreplication, rolbypassrls FROM pg_roles WHERE rolname !~ '^pg_' ORDER BY rolname" "`t"
    Write-TextLF (Join-Path $work 'roles-attributes.tsv') $roles

    # --- dumps (read-only) -----------------------------------------------------------------------------------
    Write-Log 'pg_dump (custom format)'
    $dump = Join-Path $work 'db.dump'
    Invoke-ToolToFile @('pg_dump', '-w', '-Fc', '-Z', '6', '-U', $DbUser, '-d', $Database) $dump
    if ((Get-Item -LiteralPath $dump).Length -eq 0) { Fail 'pg_dump produced an empty file' }
    Write-Log 'pg_dumpall --roles-only --no-role-passwords'
    $rolesSql = Join-Path $work 'roles.sql'
    Invoke-ToolToFile @('pg_dumpall', '-w', '--roles-only', '--no-role-passwords', '-U', $DbUser, '-l', $Database) $rolesSql
    if ((Get-Item -LiteralPath $rolesSql).Length -eq 0) { Fail 'pg_dumpall produced an empty file' }

    # --- row counts from the dump ----------------------------------------------------------------------------
    Write-Log 'counting rows per table in the dump'
    $counts = Get-DumpCounts $dump
    if ($counts.Count -eq 0) { Fail 'no table data found in the dump' }
    Write-TextLF (Join-Path $work 'counts.tsv') $counts

    # --- optional encryption ---------------------------------------------------------------------------------
    $encryption = 'none'
    foreach ($f in 'db.dump', 'roles.sql') {
        $plain = Join-Path $work $f
        if ($AgeRecipientsFile) {
            $encryption = 'age'
            & age -R $AgeRecipientsFile -o "$plain.age" $plain
            if ($LASTEXITCODE -ne 0) { Fail "age failed for $f" }
            Remove-Item -LiteralPath $plain -Force
        } elseif ($GpgRecipient) {
            $encryption = 'gpg'
            & gpg --batch --yes --quiet --encrypt --recipient $GpgRecipient --output "$plain.gpg" $plain
            if ($LASTEXITCODE -ne 0) { Fail "gpg failed for $f" }
            Remove-Item -LiteralPath $plain -Force
        }
    }

    Write-TextLF (Join-Path $work 'backup.meta') @(
        "database=$Database", "created_utc=$ts", "server_version=$serverVersion", "system_identifier=$sysid",
        "alembic_version=$alembic", "public_tables=$publicTables", "rls_tables=$rlsTables",
        "dump_tables_with_data_section=$($counts.Count)", 'dump_format=custom', "encryption=$encryption")

    # --- manifest (sha256sum format) -------------------------------------------------------------------------
    $files = Get-ChildItem -LiteralPath $work -File | Where-Object { $_.Name -ne 'SHA256SUMS' } | Sort-Object Name
    $manifest = foreach ($f in $files) { '{0}  {1}' -f (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant(), $f.Name }
    Write-TextLF (Join-Path $work 'SHA256SUMS') $manifest
    foreach ($line in $manifest) {
        $hash, $fname = $line -split '  ', 2
        if ((Get-FileHash -LiteralPath (Join-Path $work $fname) -Algorithm SHA256).Hash.ToLowerInvariant() -ne $hash) { Fail "checksum verification failed for $fname" }
    }

    Rename-Item -LiteralPath $work -NewName $name
    $success = $true
    Write-Log "complete: $final (alembic $alembic, $($counts.Count) tables, encryption $encryption)"
}
finally {
    if (-not $success -and (Test-Path -LiteralPath $work)) {
        Remove-Item -LiteralPath $work -Recurse -Force
        Write-Log 'failed; partial output removed'
    }
}

# --- retention -----------------------------------------------------------------------------------------------
$cutoff = (Get-Date).ToUniversalTime().AddDays(-$KeepDays).ToString("yyyyMMdd'T'HHmmss'Z'")
$runs = Get-ChildItem -LiteralPath $BackupDir -Directory |
    Where-Object { $_.Name -match "^vapt360-backup-$([regex]::Escape($Database))-\d{8}T\d{6}Z$" } |
    Sort-Object Name -Descending
$i = 0
foreach ($run in $runs) {
    $i++
    if ($run.Name -eq $name) { continue }
    $stamp = $run.Name.Substring($run.Name.Length - 16)
    if ($i -gt $KeepCount -or [string]::CompareOrdinal($stamp, $cutoff) -lt 0) {
        Write-Log "pruning $($run.Name)"
        Remove-Item -LiteralPath $run.FullName -Recurse -Force
    }
}
exit 0
