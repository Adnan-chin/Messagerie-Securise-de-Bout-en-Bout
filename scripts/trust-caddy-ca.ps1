<#
.SYNOPSIS
  Fait approuver par Windows la CA locale de Caddy (HTTPS de developpement sur https://localhost).

.DESCRIPTION
  En mode dev, Caddy signe ses certificats avec sa propre autorite de certification
  ("Caddy Local Authority"), creee au premier demarrage et stockee dans le volume Docker
  caddy_data. Cette CA n'est connue de personne : tant que son certificat racine n'est pas
  dans les "Autorites de certification racines de confiance" de Windows, le navigateur
  affiche un avertissement.

  Ce script, a lancer UNE SEULE FOIS apres `docker compose up -d --build` :
    1. recupere le certificat racine PUBLIC (root.crt) dans le conteneur ecc_client ;
    2. verifie que c'est bien une CA "Caddy Local Authority" (et pas un fichier quelconque) ;
    3. l'installe dans Cert:\LocalMachine\Root (demande les droits administrateur : une
       fenetre UAC s'ouvre) ; Edge et Chrome utilisent ce magasin ;
    4. teste https://localhost avec la validation de certificat de Windows.

  Seul le certificat PUBLIC est copie. La cle privee de la CA reste dans le volume Docker.

  Installer la CA dans Docker ne suffit PAS : ni Windows ni les navigateurs ne lisent les
  certificats approuves d'un conteneur. L'installation dans le magasin Windows est
  indispensable, et c'est ce que fait ce script.

  Si le volume caddy_data est supprime (docker compose down -v), Caddy cree une NOUVELLE CA :
  relancez le script (il le detecte et signale les anciennes CA a retirer avec -RemoveStale).

.PARAMETER Uninstall
  Retire du magasin Windows les CA "Caddy Local Authority" (confirmation demandee, sauf -Force).

.PARAMETER RemoveStale
  Apres l'installation, retire aussi les anciennes CA "Caddy Local Authority" (autres empreintes).

.PARAMETER Container
  Nom du conteneur Caddy (defaut : ecc_client).

.PARAMETER Url
  Adresse testee a la fin (defaut : https://localhost ; ajoutez le port si vous avez change HTTPS_PORT).

.PARAMETER TimeoutSec
  Attente maximale de la creation de la CA par Caddy (defaut : 90 s).

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\scripts\trust-caddy-ca.ps1
  powershell -ExecutionPolicy Bypass -File .\scripts\trust-caddy-ca.ps1 -RemoveStale
  powershell -ExecutionPolicy Bypass -File .\scripts\trust-caddy-ca.ps1 -Uninstall
#>
[CmdletBinding()]
param(
  [switch]$Uninstall,
  [switch]$RemoveStale,
  [switch]$Force,
  [string]$Container = 'ecc_client',
  [string]$Url = 'https://localhost',
  [int]$TimeoutSec = 90,
  # Usage interne : relance elevee, ne traite qu'un fichier deja valide par l'appelant.
  [string]$ElevatedInstallFile = '',
  [string]$ExpectedThumbprint = '',
  [switch]$ElevatedRemoveStale
)

# 'Continue' (pas 'Stop') : dans Windows PowerShell 5.1, 'Stop' transforme toute ligne ecrite par
# un programme natif sur stderr (docker) en erreur fatale. Les echecs sont detectes avec
# $LASTEXITCODE et `throw`.
$ErrorActionPreference = 'Continue'

$CaPathInContainer = '/data/caddy/pki/authorities/local/root.crt'
$CaSubjectPattern  = 'CN=Caddy Local Authority*'

# ------------------------------------------------------------------ helpers
function Step($text) { Write-Host "`n==> $text" -ForegroundColor Cyan }
function Ok($text)   { Write-Host "    OK  $text" -ForegroundColor Green }
function Warn($text) { Write-Host "    !!  $text" -ForegroundColor Yellow }

function Test-IsAdmin {
  $id = [Security.Principal.WindowsIdentity]::GetCurrent()
  return ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-Cert($path) {
  # New-Object : compatible Windows PowerShell 5.1 et PowerShell 7.
  return New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList $path
}

function Test-IsCaddyLocalCa($cert) {
  # Un certificat racine auto-signe, de type CA, dont le nom est celui de la CA locale de Caddy.
  if ($cert.Subject -notlike $CaSubjectPattern) { return $false }
  if ($cert.Subject -ne $cert.Issuer) { return $false }
  $bc = $cert.Extensions | Where-Object { $_ -is [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension] }
  return ($null -ne $bc -and $bc.CertificateAuthority)
}

function Get-InstalledCaddyCas {
  $found = @()
  foreach ($loc in 'LocalMachine', 'CurrentUser') {
    $found += Get-ChildItem "Cert:\$loc\Root" -ErrorAction SilentlyContinue |
      Where-Object { $_.Subject -like $CaSubjectPattern } |
      ForEach-Object { [pscustomobject]@{ Location = $loc; Thumbprint = $_.Thumbprint; Subject = $_.Subject; NotAfter = $_.NotAfter } }
  }
  return $found
}

function Invoke-Elevated([string[]]$ScriptArgs) {
  # Relance CE script dans une fenetre administrateur (UAC) et attend la fin.
  $exe = (Get-Process -Id $PID).Path
  $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"{0}"' -f $PSCommandPath)) + $ScriptArgs
  try {
    $p = Start-Process -FilePath $exe -ArgumentList $argList -Verb RunAs -Wait -PassThru -ErrorAction Stop
  } catch {
    throw "Droits administrateur refuses ou fenetre UAC annulee : la CA n'a pas ete installee. ($($_.Exception.Message))"
  }
  return $p.ExitCode
}

# ------------------------------------------------------------------ mode eleve (interne)
if ($ElevatedInstallFile -or $ElevatedRemoveStale) {
  if (-not (Test-IsAdmin)) { Write-Host 'Il faut les droits administrateur.' -ForegroundColor Red; exit 1 }
  try {
    if ($ElevatedInstallFile) {
      $cert = Get-Cert $ElevatedInstallFile
      # Contrôles refaits ICI, dans le processus eleve : on n'installe que ce que l'on a verifie.
      if (-not (Test-IsCaddyLocalCa $cert)) { throw "Le fichier n'est pas une CA racine 'Caddy Local Authority'." }
      if ($cert.Thumbprint -ne $ExpectedThumbprint) { throw 'Empreinte inattendue : fichier modifie entre-temps ?' }
      & certutil.exe -addstore -f Root $ElevatedInstallFile | Out-Null
      if ($LASTEXITCODE -ne 0) { throw "certutil -addstore a echoue (code $LASTEXITCODE)." }
      Write-Host "CA installee : $($cert.Thumbprint)" -ForegroundColor Green
    }
    if ($ElevatedRemoveStale) {
      foreach ($c in (Get-ChildItem 'Cert:\LocalMachine\Root' | Where-Object { $_.Subject -like $CaSubjectPattern -and $_.Thumbprint -ne $ExpectedThumbprint })) {
        Remove-Item -LiteralPath "Cert:\LocalMachine\Root\$($c.Thumbprint)" -ErrorAction Stop
        Write-Host "Ancienne CA retiree : $($c.Thumbprint)" -ForegroundColor Yellow
      }
    }
    exit 0
  } catch {
    Write-Host "ERREUR : $($_.Exception.Message)" -ForegroundColor Red
    exit 1
  }
}

# ------------------------------------------------------------------ desinstallation
if ($Uninstall) {
  Step 'Desinstallation des CA locales de Caddy'
  $installed = @(Get-InstalledCaddyCas)
  if ($installed.Count -eq 0) { Ok 'Aucune CA "Caddy Local Authority" dans les magasins Windows.'; return }
  $installed | Format-Table Location, Thumbprint, Subject, NotAfter -AutoSize | Out-String | Write-Host
  if (-not $Force) {
    $answer = Read-Host 'Retirer ces certificats ? (o/N)'
    if ($answer -notmatch '^(o|oui|y|yes)$') { Warn 'Annule, rien n''a ete retire.'; return }
  }
  $needMachine = @($installed | Where-Object { $_.Location -eq 'LocalMachine' }).Count -gt 0
  if ($needMachine -and -not (Test-IsAdmin)) {
    Write-Host 'Relance en administrateur (fenetre UAC)...'
    # Relance avec une empreinte impossible : tout "Caddy Local Authority" est alors considere comme ancien.
    $code = Invoke-Elevated @('-ElevatedRemoveStale', '-ExpectedThumbprint', '0000')
    if ($code -ne 0) { throw 'Retrait LocalMachine echoue.' }
  } elseif ($needMachine) {
    foreach ($c in ($installed | Where-Object { $_.Location -eq 'LocalMachine' })) {
      Remove-Item -LiteralPath "Cert:\LocalMachine\Root\$($c.Thumbprint)"
    }
  }
  foreach ($c in ($installed | Where-Object { $_.Location -eq 'CurrentUser' })) {
    Remove-Item -LiteralPath "Cert:\CurrentUser\Root\$($c.Thumbprint)"
  }
  Ok 'CA locales de Caddy retirees. (Un navigateur ouvert peut garder l''ancien etat jusqu''a son redemarrage.)'
  return
}

# ------------------------------------------------------------------ 1. Docker et conteneur
Step "Recherche du conteneur $Container"
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
  throw 'docker est introuvable. Installez et demarrez Docker Desktop.'
}
$running = (docker inspect -f '{{.State.Running}}' $Container 2>$null | Out-String).Trim()
if ($LASTEXITCODE -ne 0 -or $running -ne 'true') {
  throw "Le conteneur $Container ne tourne pas. Lancez d'abord, depuis la racine du projet :  docker compose up -d --build"
}
Ok "$Container tourne"

# ------------------------------------------------------------------ 2. recuperer le root.crt PUBLIC
Step 'Recuperation du certificat racine public de la CA locale'
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("caddy-local-root-{0}.crt" -f ([Guid]::NewGuid().ToString('N')))
try {
  $deadline = (Get-Date).AddSeconds($TimeoutSec)
  $copied = $false
  while ((Get-Date) -lt $deadline) {
    # Caddy cree la CA au demarrage, quand il prepare le certificat de localhost : on attend.
    docker cp "${Container}:${CaPathInContainer}" $tmp 2>$null | Out-Null
    if ($LASTEXITCODE -eq 0 -and (Test-Path $tmp)) { $copied = $true; break }
    Start-Sleep -Seconds 2
  }
  if (-not $copied) {
    throw "root.crt introuvable apres $TimeoutSec s. Verifiez que Caddy est en mode dev (CADDY_MODE=dev) : docker logs $Container"
  }

  $cert = Get-Cert $tmp
  if (-not (Test-IsCaddyLocalCa $cert)) {
    throw "Le fichier recupere n'est pas la CA racine 'Caddy Local Authority' (sujet : $($cert.Subject)). Rien n'est installe."
  }
  $thumb = $cert.Thumbprint
  Ok "CA : $($cert.Subject)"
  Ok "Empreinte SHA-1 : $thumb   (valide jusqu'au $($cert.NotAfter.ToString('yyyy-MM-dd')))"

  # ---------------------------------------------------------------- 3. installation
  Step 'Installation dans les autorites racines de confiance de Windows'
  $installed = @(Get-InstalledCaddyCas)
  $already = @($installed | Where-Object { $_.Thumbprint -eq $thumb -and $_.Location -eq 'LocalMachine' }).Count -gt 0
  if ($already) {
    Ok 'Cette CA est deja approuvee (LocalMachine\Root). Rien a installer.'
  } else {
    if (Test-IsAdmin) {
      & certutil.exe -addstore -f Root $tmp | Out-Null
      if ($LASTEXITCODE -ne 0) { throw "certutil -addstore a echoue (code $LASTEXITCODE)." }
    } else {
      Write-Host 'Les droits administrateur sont necessaires : une fenetre UAC va s''ouvrir...'
      $code = Invoke-Elevated @('-ElevatedInstallFile', ('"{0}"' -f $tmp), '-ExpectedThumbprint', $thumb)
      if ($code -ne 0) { throw 'L''installation avec les droits administrateur a echoue.' }
    }
    $check = @(Get-InstalledCaddyCas | Where-Object { $_.Thumbprint -eq $thumb -and $_.Location -eq 'LocalMachine' }).Count -gt 0
    if (-not $check) { throw 'La CA n''apparait pas dans LocalMachine\Root apres installation.' }
    Ok 'CA installee dans LocalMachine\Root'
  }

  # ---------------------------------------------------------------- anciennes CA
  $stale = @(Get-InstalledCaddyCas | Where-Object { $_.Thumbprint -ne $thumb })
  if ($stale.Count -gt 0) {
    if ($RemoveStale) {
      if (Test-IsAdmin) {
        foreach ($c in ($stale | Where-Object { $_.Location -eq 'LocalMachine' })) { Remove-Item -LiteralPath "Cert:\LocalMachine\Root\$($c.Thumbprint)" }
      } elseif (@($stale | Where-Object { $_.Location -eq 'LocalMachine' }).Count -gt 0) {
        [void](Invoke-Elevated @('-ElevatedRemoveStale', '-ExpectedThumbprint', $thumb))
      }
      foreach ($c in ($stale | Where-Object { $_.Location -eq 'CurrentUser' })) { Remove-Item -LiteralPath "Cert:\CurrentUser\Root\$($c.Thumbprint)" }
      Ok "$($stale.Count) ancienne(s) CA retiree(s)"
    } else {
      Warn "$($stale.Count) ancienne(s) CA 'Caddy Local Authority' sont toujours approuvees (volume recree ?) :"
      $stale | ForEach-Object { Warn "  $($_.Location)  $($_.Thumbprint)" }
      Warn 'Elles ne servent plus a rien : relancez avec -RemoveStale pour les retirer.'
    }
  }
}
finally {
  Remove-Item -LiteralPath $tmp -ErrorAction SilentlyContinue
}

# ------------------------------------------------------------------ 4. test de bout en bout
Step "Test de $Url avec la validation de certificat de Windows"
try {
  # Windows PowerShell 5.1 : TLS 1.2 explicite (selon la version, TLS 1.0 serait tente).
  try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch { }
  $r = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 15
  Ok "HTTP $($r.StatusCode) : certificat approuve, aucun avertissement HTTPS."
} catch {
  Warn "Le test a echoue : $($_.Exception.Message)"
  Warn 'Si le message parle de certificat : fermez et rouvrez le navigateur, puis relancez ce test.'
  Warn 'Si la connexion est refusee : docker compose ps  /  docker logs ecc_client  (port different : -Url https://localhost:PORT).'
}

Write-Host ''
Write-Host 'Termine. Fermez puis rouvrez votre navigateur, puis ouvrez ' -NoNewline
Write-Host $Url -ForegroundColor Green
Write-Host 'Chrome et Edge utilisent le magasin Windows. Firefox le lit aussi si security.enterprise_roots.enabled = true (about:config) ;'
Write-Host 'sinon importez le certificat dans Firefox (Parametres > Vie privee et securite > Certificats).'
