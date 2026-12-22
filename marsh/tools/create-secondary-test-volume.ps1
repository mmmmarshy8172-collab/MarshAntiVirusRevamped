# Creates a disposable 2 GiB dynamic VHDX test volume inside this VM.
# It never selects, initializes, formats, or modifies an existing physical disk.
# Run from an elevated PowerShell session in the isolated test VM.

$ErrorActionPreference = 'Stop'
$root = Join-Path $env:ProgramData 'MarshAntiVirusTest'
$vhd = Join-Path $root 'Marsh-Secondary-Test-Volume.vhdx'

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'Open PowerShell as Administrator inside the disposable VM, then rerun this script.'
}

if (Test-Path -LiteralPath $vhd) {
  throw "Refusing to overwrite an existing test image: $vhd"
}

New-Item -ItemType Directory -Path $root -Force | Out-Null
$diskpartScript = Join-Path $env:TEMP ('marsh-vhd-' + [guid]::NewGuid().ToString('N') + '.txt')
@(
  "create vdisk file=`"$vhd`" maximum=2048 type=expandable"
  "select vdisk file=`"$vhd`""
  'attach vdisk'
) | Set-Content -LiteralPath $diskpartScript -Encoding ASCII

try {
  $output = & diskpart.exe /s $diskpartScript 2>&1
  if ($LASTEXITCODE -ne 0 -or ($output -join "`n") -match 'Virtual Disk Service error|DiskPart has encountered an error') {
    throw "DiskPart could not create and attach the new test VHDX. $($output -join ' ')"
  }
} finally {
  Remove-Item -LiteralPath $diskpartScript -Force -ErrorAction SilentlyContinue
}

$image = Get-DiskImage -ImagePath $vhd
if (-not $image.Attached) { throw 'The new VHDX was not attached; no partitioning was attempted.' }
$disk = $image | Get-Disk
if ($null -eq $disk -or $disk.PartitionStyle -ne 'RAW') {
  throw 'Safety check failed: the attached image is not a new RAW virtual disk. No formatting was attempted.'
}

Initialize-Disk -Number $disk.Number -PartitionStyle GPT -PassThru | Out-Null
$partition = New-Partition -DiskNumber $disk.Number -UseMaximumSize -AssignDriveLetter
$volume = $partition | Format-Volume -FileSystem NTFS -NewFileSystemLabel 'MARSH_TEST' -Confirm:$false

[pscustomobject]@{
  Status = 'Created and attached'
  Vhdx = $vhd
  Drive = ($volume.DriveLetter + ':\\')
  FileSystem = $volume.FileSystem
  SizeGiB = [math]::Round($volume.Size / 1GB, 2)
  Note = 'Disposable secondary test volume. Do not store personal files on it.'
} | Format-List
