$ErrorActionPreference = 'Stop'

switch ($env:CELL_EXPECTED_ARCH) {
  'x86_64' {
    $dbgArch = 'x64'
    $expectedMachine = 0x8664
  }
  'arm64' {
    $dbgArch = 'arm64'
    $expectedMachine = 0xAA64
  }
  default {
    Write-Host "::warning::Unsupported Windows architecture '$env:CELL_EXPECTED_ARCH' for CDB setup"
    exit 1
  }
}

function Get-PeMachine([string]$Path) {
  $stream = [System.IO.File]::OpenRead($Path)
  try {
    $reader = New-Object System.IO.BinaryReader($stream)
    if ($reader.ReadUInt16() -ne 0x5A4D) {
      return $null
    }
    $stream.Seek(0x3C, [System.IO.SeekOrigin]::Begin) | Out-Null
    $peOffset = $reader.ReadUInt32()
    $stream.Seek($peOffset, [System.IO.SeekOrigin]::Begin) | Out-Null
    if ($reader.ReadUInt32() -ne 0x00004550) {
      return $null
    }
    return [int]$reader.ReadUInt16()
  } finally {
    $stream.Dispose()
  }
}

function Find-NativeCdbDir([string]$Arch, [int]$Machine) {
  $roots = @(${env:ProgramFiles(x86)}, $env:ProgramFiles) | Where-Object { $_ } | Select-Object -Unique
  foreach ($root in $roots) {
    $dir = Join-Path $root "Windows Kits\10\Debuggers\$Arch"
    $exe = Join-Path $dir 'cdb.exe'
    if (Test-Path -LiteralPath $exe -PathType Leaf) {
      $actualMachine = Get-PeMachine $exe
      if ($actualMachine -eq $Machine) {
        return $dir
      }
      if ($null -eq $actualMachine) {
        Write-Host "::warning::Found $exe but could not read its PE machine header (expected 0x$($Machine.ToString('X4')))"
      } else {
        Write-Host ("::warning::Found {0} with PE machine 0x{1:X4} (expected 0x{2:X4})" -f $exe, $actualMachine, $Machine)
      }
    }
  }
  return $null
}

function Test-MicrosoftSigned([string]$Path) {
  $sig = Get-AuthenticodeSignature -LiteralPath $Path
  return (
    $sig.Status -eq 'Valid' -and
    $sig.SignerCertificate -and
    $sig.SignerCertificate.Subject -match '(^|,\s*)CN=Microsoft Corporation(,|$)'
  )
}

$dbgDir = Find-NativeCdbDir -Arch $dbgArch -Machine $expectedMachine
if (-not $dbgDir) {
  Write-Host "Native $dbgArch cdb.exe not found in Windows Kits; attempting to install OptionId.WindowsDesktopDebuggers"

  $uninstallKeys = @(
    'HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*'
  )
  $sdkEntries = Get-ItemProperty -Path $uninstallKeys -ErrorAction SilentlyContinue |
    Where-Object {
      $_.DisplayName -match 'Windows Software Development Kit' -and
      $_.BundleCachePath -and
      (Test-Path -LiteralPath $_.BundleCachePath -PathType Leaf)
    } |
    Sort-Object -Descending -Property @{
      Expression = {
        $v = $null
        if ([version]::TryParse([string]$_.DisplayVersion, [ref]$v)) { $v } else { [version]'0.0.0.0' }
      }
    }

  foreach ($entry in $sdkEntries) {
    $cachePath = [string]$entry.BundleCachePath
    if (-not (Test-MicrosoftSigned $cachePath)) {
      Write-Host "::warning::Skipping cached SDK installer without valid Microsoft signature: $cachePath"
      continue
    }
    Write-Host "Running cached Microsoft-signed Windows SDK installer ($($entry.DisplayName)): $cachePath"
    $proc = Start-Process -FilePath $cachePath -ArgumentList @('/features', 'OptionId.WindowsDesktopDebuggers', '/q', '/norestart') -Wait -PassThru
    Write-Host ("Cached Windows SDK installer exited with code {0} (0x{1:X8})" -f $proc.ExitCode, ($proc.ExitCode -band 0xFFFFFFFF))
    $dbgDir = Find-NativeCdbDir -Arch $dbgArch -Machine $expectedMachine
    if ($dbgDir) {
      break
    }
    if ($proc.ExitCode -ne 0 -and $proc.ExitCode -ne 3010) {
      Write-Host ("::warning::Cached Windows SDK installer failed with code {0} (0x{1:X8})" -f $proc.ExitCode, ($proc.ExitCode -band 0xFFFFFFFF))
    }
  }
}

if (-not $dbgDir) {
  $wingetCmd = Get-Command winget.exe -ErrorAction SilentlyContinue
  if (-not $wingetCmd) {
    Write-Host "::warning::Native $dbgArch cdb.exe is unavailable and winget.exe was not found on PATH"
    exit 1
  }

  Write-Host "Installing Debugging Tools for Windows via official winget package Microsoft.WindowsSDK.10.0.26100 (x86 bootstrapper installs native kit components)"
  & $wingetCmd.Source install `
    --exact `
    --id Microsoft.WindowsSDK.10.0.26100 `
    --source winget `
    --architecture x86 `
    --accept-package-agreements `
    --accept-source-agreements `
    --disable-interactivity `
    --force `
    --override '/features OptionId.WindowsDesktopDebuggers /q /norestart'
  $wingetExit = $LASTEXITCODE
  $global:LASTEXITCODE = 0
  Write-Host ("winget exited with code {0} (0x{1:X8})" -f $wingetExit, ($wingetExit -band 0xFFFFFFFF))
  $dbgDir = Find-NativeCdbDir -Arch $dbgArch -Machine $expectedMachine
  if (-not $dbgDir -and $wingetExit -ne 0) {
    Write-Host ("::warning::winget install of Microsoft.WindowsSDK.10.0.26100 failed with exit code {0} (0x{1:X8})" -f $wingetExit, ($wingetExit -band 0xFFFFFFFF))
    exit 1
  }
}

if (-not $dbgDir) {
  Write-Host "::warning::Native $dbgArch cdb.exe was still not found under Windows Kits\10\Debuggers\$dbgArch after installation attempt"
  exit 1
}

$cdbExe = Join-Path $dbgDir 'cdb.exe'
Add-Content -LiteralPath $env:GITHUB_PATH -Value $dbgDir -Encoding utf8NoBOM
Write-Host "Added native $dbgArch CDB directory to GITHUB_PATH: $dbgDir"
$prevEap = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
try {
  $cdbVersionOutput = & $cdbExe -version 2>&1
  $cdbVersionExit = $LASTEXITCODE
  $global:LASTEXITCODE = 0
} finally {
  $ErrorActionPreference = $prevEap
}
if ($cdbVersionOutput) {
  $cdbVersionOutput | ForEach-Object { Write-Host $_ }
}
if ($cdbVersionExit -ne 0) {
  Write-Host "::warning::$cdbExe -version exited with code $cdbVersionExit"
}
$global:LASTEXITCODE = 0
exit 0
