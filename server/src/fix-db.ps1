<#
.SYNOPSIS
  Makes the running database match .env: database, schema, MIGRATIONS, app role,
  passwords and grants. Then rebuilds the server instances (and Caddy / client)
  and checks /health on every instance.

.DESCRIPTION
  Run it from anywhere (it moves to the PROJECT ROOT, where docker-compose.yml
  and .env are), in PowerShell:

      powershell -ExecutionPolicy Bypass -File .\server\src\fix-db.ps1          # keeps your data
      powershell -ExecutionPolicy Bypass -File .\server\src\fix-db.ps1 -Reset   # wipes the database, fresh start

  Order of the database steps on an EXISTING database (the order matters):
      1. migration 002  (db/migrations/002_visibility_and_recovery.sql) when the
         database predates the e-mail / visibility features. It must come FIRST:
         the grants of step 2 name the columns it creates.
      2. app role + grants (db/create_app_role.sql)
      3. migration 003  (db/migrations/003_email_update_grant.sql): already
         covered by step 2, run last anyway; idempotent.
  Both migrations are idempotent: running this script twice is harmless.

  Why this script exists: editing .env does NOT change a database that
  already exists. Postgres reads POSTGRES_* and runs db/init/ only the very
  first time the volume is created. After that, roles and passwords live in
  the volume, and must be changed with SQL. That is what this script does.

  Every psql command runs inside the container through the local socket,
  as the admin, so it works even if the admin password in .env changed.
#>
param([switch]$Reset)

# 'Continue', not 'Stop': in Windows PowerShell 5.1, 'Stop' turns any line a
# native program writes to stderr (docker progress, postgres logs) into a
# fatal error. Failures are detected with $LASTEXITCODE and `throw` instead.
$ErrorActionPreference = 'Continue'
# The script lives in server/src/: the project root is two levels up. Everything
# below (.env, docker compose) happens there; SQL files are read from server/src.
$Srv  = $PSScriptRoot
$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Set-Location $Root
# Windows PowerShell 5.1 pipes text to native programs as ASCII by default:
# force UTF-8 so the SQL files reach psql intact.
$OutputEncoding = [System.Text.UTF8Encoding]::new($false)

# ---------------------------------------------------------------- helpers
function Step($text) { Write-Host "`n==> $text" -ForegroundColor Cyan }
function Ok($text)   { Write-Host "    OK  $text" -ForegroundColor Green }

# Runs docker compose with the given arguments and stops on failure.
function Compose {
  docker compose @args
  if ($LASTEXITCODE -ne 0) { throw "docker compose $args failed" }
}

# Reads KEY=VALUE lines of .env into a hashtable (comments and blanks ignored).
function Read-DotEnv($path) {
  if (-not (Test-Path $path)) { throw "$path not found. Copy .env.example to .env first." }
  $vars = @{}
  foreach ($line in Get-Content $path) {
    if ($line -match '^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$') {
      $vars[$matches[1]] = $matches[2].Trim()
    }
  }
  return $vars
}

# True when a container exists (running or not).
function Container-Exists($name) {
  $id = docker ps -aq --filter "name=^${name}$" 2>$null
  return [bool]($id | Out-String).Trim()
}

# Waits until a container's Docker healthcheck reports "healthy".
function Wait-Healthy($container, $timeoutSec = 120) {
  $deadline = (Get-Date).AddSeconds($timeoutSec)
  while ((Get-Date) -lt $deadline) {
    $status = docker inspect -f '{{.State.Health.Status}}' $container 2>$null
    if ($status -eq 'healthy') { Ok "$container is healthy"; return }
    Start-Sleep -Seconds 2
  }
  throw "$container not healthy after $timeoutSec s. See: docker logs $container"
}

# One SQL statement as the admin, in database $dbName. Returns the output.
function Psql($sql, $dbName = $db) {
  $out = docker exec ecc_db psql -U $admin -d $dbName -v ON_ERROR_STOP=1 -tAc $sql
  if ($LASTEXITCODE -ne 0) { throw "psql failed: $sql" }
  return ($out | Out-String).Trim()
}

# ---------------------------------------------------------------- 1. .env
Step 'Checking .env'
$e = Read-DotEnv '.env'

foreach ($k in 'POSTGRES_USER','POSTGRES_PASSWORD','DB_NAME','APP_DB_USER','APP_DB_PASSWORD','DATABASE_URL','REDIS_PASSWORD') {
  if (-not $e[$k]) { throw "$k is missing or empty in .env" }
}
$admin   = $e['POSTGRES_USER']
$db      = $e['DB_NAME']
$appUser = $e['APP_DB_USER']
$appPw   = $e['APP_DB_PASSWORD']

# POSTGRES_DB in .env conflicts with DB_NAME (compose uses DB_NAME).
if ($e.ContainsKey('POSTGRES_DB')) {
  throw "Remove the POSTGRES_DB line from .env: the database name comes from DB_NAME ($db)."
}
# Characters like & + @ # : / break DATABASE_URL or the shell commands.
foreach ($k in 'POSTGRES_PASSWORD','APP_DB_PASSWORD','REDIS_PASSWORD') {
  if ($e[$k] -notmatch '^[A-Za-z0-9_-]{16,}$') {
    throw "$k must be 16+ chars of letters, digits, - or _ only. Generate one with: node -e `"console.log(require('crypto').randomBytes(24).toString('base64url'))`""
  }
}
foreach ($k in 'POSTGRES_USER','APP_DB_USER','DB_NAME') {
  if ($e[$k] -notmatch '^[a-z_][a-z0-9_]*$') { throw "$k must be lowercase letters, digits and _ only" }
}
$expectedUrl = "postgresql://${appUser}:${appPw}@db:5432/$db"
if ($e['DATABASE_URL'] -ne $expectedUrl) {
  throw "DATABASE_URL must be exactly: postgresql://${appUser}:<APP_DB_PASSWORD>@db:5432/$db"
}
if ((Get-Content '.env' -Raw) -match "`r") {
  Write-Warning '.env has Windows (CRLF) line endings: converting to LF.'
  $text = (Get-Content '.env' -Raw) -replace "`r`n", "`n"
  [System.IO.File]::WriteAllText((Resolve-Path '.env'), $text, [System.Text.UTF8Encoding]::new($false))
}
Ok ".env is consistent (db=$db, app role=$appUser)"

# ---------------------------------------------------------------- reset mode
if ($Reset) {
  Step 'RESET: deleting the database volume and starting from scratch'
  # NOT "down -v": that would also delete Caddy's volumes (local CA in dev, Let's Encrypt
  # certificates and account in production). Only the database volume is removed.
  Compose down
  docker volume rm messagerie-e2e_pgdata 2>$null | Out-Null
  Compose up -d --build
  Wait-Healthy 'ecc_db'
  $log = docker logs ecc_db 2>&1 | Out-String
  if ($log -notmatch 'role .* ready') {
    throw "02_app_role.sh did not run. Check: docker logs ecc_db (look for CRLF errors)."
  }
  Ok 'schema and app role created by db/init/'
}
else {
  # ------------------------------------------------------------ 2. database
  Step 'Starting the database'
  Compose up -d db
  Wait-Healthy 'ecc_db'

  Step "Making sure database '$db' exists"
  if ((Psql "SELECT 1 FROM pg_database WHERE datname = '$db'" 'postgres') -ne '1') {
    Psql "CREATE DATABASE $db" 'postgres' | Out-Null
    Ok "created database $db"
  } else { Ok "database $db exists" }

  # ------------------------------------------------------------ 3. schema
  Step 'Making sure the schema exists'
  if (-not (Psql "SELECT to_regclass('public.users')")) {
    Get-Content (Join-Path $Srv 'db/init/01_schema.sql') -Raw |
      docker exec -i ecc_db psql -U $admin -d $db -v ON_ERROR_STOP=1 -q
    if ($LASTEXITCODE -ne 0) { throw 'loading db/init/01_schema.sql failed' }
    Ok 'schema created from db/init/01_schema.sql'
  } else {
    $hasReplay = Psql "SELECT 1 FROM pg_constraint WHERE conname = 'messages_no_replay'"
    if ($hasReplay -ne '1') {
      throw ("Old schema detected (no messages_no_replay constraint). " +
             "Run again with -Reset, or add it by hand: ALTER TABLE messages ADD CONSTRAINT " +
             "messages_no_replay UNIQUE (session_id, sender_id, epoch, counter);")
    }
    Ok 'schema is up to date'

    # ---------------------------------------------------------- 3b. migration 002
    # A database created before the e-mail / visibility features has no
    # users.key_version column. 002 is idempotent, but it is only run (and
    # announced) when needed. It MUST run before the role script (step 4).
    Step 'Checking migration 002 (visibility + e-mail recovery)'
    $hasKeyVersion = Psql "SELECT 1 FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'users' AND column_name = 'key_version'"
    $hasOtps = Psql "SELECT to_regclass('public.email_otps')"
    if ($hasKeyVersion -ne '1' -or -not $hasOtps) {
      Get-Content (Join-Path $Srv 'db/migrations/002_visibility_and_recovery.sql') -Raw |
        docker exec -i ecc_db psql -U $admin -d $db -v ON_ERROR_STOP=1 -q
      if ($LASTEXITCODE -ne 0) { throw 'migration 002 failed' }
      Ok 'migration 002 applied (users: is_public, email, email_verified, key_version, keys_updated_at; table email_otps)'
    } else { Ok 'migration 002 already applied' }
  }

  # ------------------------------------------------------------ 4. app role
  Step "Creating / updating role '$appUser' and its grants"
  Get-Content (Join-Path $Srv 'db/create_app_role.sql') -Raw |
    docker exec -i ecc_db psql -U $admin -d $db -v ON_ERROR_STOP=1 -q `
      -v "app_user=$appUser" -v "app_password=$appPw" -v "db_name=$db"
  if ($LASTEXITCODE -ne 0) { throw 'db/create_app_role.sql failed' }
  # The SQL file keeps the password of a role that already exists: set it.
  Psql "ALTER ROLE $appUser WITH LOGIN PASSWORD '$appPw'" | Out-Null
  Ok "role $appUser has the password from .env"

  # Migration 003 (GRANT UPDATE (email)) comes AFTER the role exists. The role
  # script already grants it; this keeps the documented order 002 -> role -> 003
  # true for roles created by older versions of the script. Idempotent.
  Get-Content (Join-Path $Srv 'db/migrations/003_email_update_grant.sql') -Raw |
    docker exec -i ecc_db psql -U $admin -d $db -v ON_ERROR_STOP=1 -q -v "app_user=$appUser"
  if ($LASTEXITCODE -ne 0) { throw 'migration 003 failed' }
  Ok 'migration 003 applied (UPDATE on users.email)'

  # ------------------------------------------------------------ 5. admin password
  Step "Setting the admin ($admin) password from .env"
  Psql "ALTER ROLE $admin PASSWORD '$($e['POSTGRES_PASSWORD'])'" | Out-Null
  Ok 'admin password updated'

  # ------------------------------------------------------------ 6. stray role
  # An earlier attempt created "ecc_app". Remove it if it isn't the app role.
  if ($appUser -ne 'ecc_app' -and (Psql "SELECT 1 FROM pg_roles WHERE rolname = 'ecc_app'") -eq '1') {
    Step "Removing the unused role 'ecc_app'"
    Psql 'DROP OWNED BY ecc_app' | Out-Null         # its grants in this database
    Psql "REVOKE ALL ON DATABASE $db FROM ecc_app" | Out-Null
    try { Psql 'DROP ROLE ecc_app' | Out-Null; Ok 'ecc_app removed' }
    catch { Write-Warning 'ecc_app still has grants in another database (e.g. app_db_test). Harmless; drop it there later.' }
  }

  # ------------------------------------------------------------ 7. app
  Step 'Rebuilding Redis, the server instances and the client / Caddy (they read .env only at creation)'
  Compose up -d --build --force-recreate redis server server_2
  # The client image holds the compiled React app and the Caddy configuration.
  Compose up -d --build client
}

# Every server instance that exists must be healthy (ecc_server_2 may be absent
# when only one instance was started on purpose).
Wait-Healthy 'ecc_server'
if (Container-Exists 'ecc_server_2') { Wait-Healthy 'ecc_server_2' }

# ---------------------------------------------------------------- 8. checks
Step "Checking that $appUser can log in WITH its password (TCP, not the socket)"
docker exec -e "PGPASSWORD=$appPw" ecc_db psql -h 127.0.0.1 -U $appUser -d $db -tAc 'SELECT 1' | Out-Null
if ($LASTEXITCODE -ne 0) { throw "$appUser cannot log in with APP_DB_PASSWORD" }
Ok "$appUser logs in"

Step "Checking that $appUser can NOT drop tables"
docker exec -e "PGPASSWORD=$appPw" ecc_db psql -h 127.0.0.1 -U $appUser -d $db -tAc 'DROP TABLE messages' 2>$null | Out-Null
if ($LASTEXITCODE -eq 0) { throw "$appUser was able to DROP a table: privileges are wrong" }
Ok 'DROP refused, as it should be'

# /health is not published on the host (no 4040 port): ask each instance from inside.
$healthJs = "fetch('http://127.0.0.1:4040/health').then(async r=>{console.log(await r.text());process.exit(r.ok?0:1)}).catch(()=>process.exit(1))"
foreach ($c in 'ecc_server','ecc_server_2') {
  if (-not (Container-Exists $c)) { continue }
  Step "Checking /health of $c"
  $body = docker exec $c node -e $healthJs
  if ($LASTEXITCODE -ne 0) { throw "/health of $c failed ($body). See: docker logs $c --tail 30" }
  Ok $body
}

Write-Host "`nAll good. Open https://localhost (see the Readme for the one-time certificate step)." -ForegroundColor Green
