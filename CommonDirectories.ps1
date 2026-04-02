function Write-Section {
    param([string]$Title)
    Write-Host ""
    Write-Host "==== $Title ====" -ForegroundColor Cyan
}

function Write-Info {
    param([string]$Text)
    Write-Host "[i] $Text" -ForegroundColor Gray
}

function Write-Good {
    param([string]$Text)
    Write-Host "[+] $Text" -ForegroundColor Green
}

function Write-Warn {
    param([string]$Text)
    Write-Host "[!] $Text" -ForegroundColor Yellow
}

function Write-Bad {
    param([string]$Text)
    Write-Host "[X] $Text" -ForegroundColor Red
}

Clear-Host

Write-Section "PATH SCANNER"
Write-Host "Mode       : Deep Scan" -ForegroundColor Gray
Write-Host "Output     : $outputFile" -ForegroundColor Gray
Write-Host "Directories:" -ForegroundColor Gray
$directories | ForEach-Object { Write-Host "  - $_" -ForegroundColor Gray }

$directories = @(
    "$env:windir\System32",
    "$env:windir\SysWOW64", 
    "$env:USERPROFILE\AppData\Local\Temp",
    "C:\ProgramData"
)

$outputDir = "C:\Screenshare"
$outputFile = "$outputDir\paths.txt"

if (-not (Test-Path $outputDir)) {
    New-Item -ItemType Directory -Path $outputDir -Force | Out-Null
}

$microsoftRegex = [regex]::new('Microsoft|Windows|Redmond', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase -bor [System.Text.RegularExpressions.RegexOptions]::Compiled)
$trustedRegex = [regex]::new('NVIDIA|Intel|AMD|Realtek|VIA|Qualcomm|Razer|Lenovo|Dolby|HP Inc|Dell Inc|ASUS|Acer|Logitech|Corsair', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase -bor [System.Text.RegularExpressions.RegexOptions]::Compiled)
$knownCheatRegex = [regex]::new('manthe', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase -bor [System.Text.RegularExpressions.RegexOptions]::Compiled)

$knownGoodFiles = @{
    'ntoskrnl.exe' = $true
    'kernel32.dll' = $true
    'user32.dll' = $true
    'advapi32.dll' = $true
    'shell32.dll' = $true
    'explorer.exe' = $true
    'svchost.exe' = $true
    'services.exe' = $true
    'lsass.exe' = $true
    'csrss.exe' = $true
    'winlogon.exe' = $true
    'dwm.exe' = $true
}

$signatureCache = @{}

function Test-ShouldIncludeFile {
    param([System.IO.FileInfo]$FileInfo)
    
    try {
        $fileName = $FileInfo.Name
        
        if ($fileName -like "*.mui") {
            return $false
        }
        
        $extension = $FileInfo.Extension.ToLower()
        
        if ($extension -ne "") {
            $nonExecutableExtensions = @('.evtx', '.etl', '.dat', '.db', '.log', '.log1', '.log2', 
                                          '.regtrans-ms', '.blf', '.cab', '.rtf', '.inf', '.txt',
                                          '.tmp', '.bin', '.bak', '.btx', '.btr', '.wal', '.xml', '.db-wal')
            if ($nonExecutableExtensions -contains $extension) {
                return $false
            }
        }

        try {
            $stream = [System.IO.File]::OpenRead($FileInfo.FullName)
            $buffer = New-Object byte[] 2
            $bytesRead = $stream.Read($buffer, 0, 2)
            $stream.Close()
            
            if ($bytesRead -lt 2 -or $buffer[0] -ne 0x4D -or $buffer[1] -ne 0x5A) {
                return $false
            }
        }
        catch {
            return $false
        }

        if ($fileName -match '^(microsoft|windows|ms)') {
            return $false
        }
        
        if ($knownGoodFiles.ContainsKey($fileName.ToLower())) {
            return $false
        }

        try {
            $filePath = $FileInfo.FullName

            if ($signatureCache.ContainsKey($filePath)) {
                return $signatureCache[$filePath]
            }
            
            $signature = Get-AuthenticodeSignature -FilePath $filePath -ErrorAction Stop
            
            if ($signature.Status -eq "Valid" -and $signature.SignerCertificate) {
                $subject = $signature.SignerCertificate.Subject
                
                if ($knownCheatRegex.IsMatch($subject)) {
                    $signatureCache[$filePath] = $true
                    return $true
                }

                if ($microsoftRegex.IsMatch($subject) -or $trustedRegex.IsMatch($subject)) {
                    $signatureCache[$filePath] = $false
                    return $false
                }
            }
        }
        catch {
        }

        try {
            $versionInfo = $FileInfo.VersionInfo
            if ($versionInfo.CompanyName) {
                if ($microsoftRegex.IsMatch($versionInfo.CompanyName) -or $trustedRegex.IsMatch($versionInfo.CompanyName)) {
                    return $false
                }
            }
        }
        catch {
        }
        
        return $true
    }
    catch {
        return $false
    }
}

if (Test-Path $outputFile) {
    Remove-Item $outputFile -Force
}

Write-Section "SCAN START"
Write-Good "Initializing scan..."

$startTime = Get-Date
$fileCount = 0
$totalFilesChecked = 0

$stringBuilder = [System.Text.StringBuilder]::new()

foreach ($directory in $directories) {
    if (-not (Test-Path $directory)) {
        Write-Bad "Directory not found: $directory"
        continue
    }

    Write-Section "SCANNING"
    Write-Warn "$directory"

    $dirStartTime = Get-Date
    $dirFileCount = 0

    try {
        $files = Get-ChildItem -Path $directory -File -Recurse -Force -ErrorAction SilentlyContinue |
                 Where-Object { $_.Length -ge 300KB }

        $totalInDir = $files.Count
        $currentIndex = 0

        foreach ($fileInfo in $files) {
            $currentIndex++
            $totalFilesChecked++

            if ($totalInDir -gt 0) {
                $percent = [int](($currentIndex / $totalInDir) * 100)
                Write-Progress -Activity "Scanning $directory" `
                               -Status "$currentIndex / $totalInDir files" `
                               -PercentComplete $percent
            }

            try {
                if ($totalFilesChecked % 500 -eq 0) {
                    Write-Info "Checked: $totalFilesChecked | Found: $fileCount"
                }

                if (Test-ShouldIncludeFile -FileInfo $fileInfo) {
                    [void]$stringBuilder.AppendLine($fileInfo.FullName)
                    $fileCount++
                    $dirFileCount++
                }
            }
            catch {
                continue
            }
        }

        Write-Progress -Activity "Scanning $directory" -Completed

        $dirTime = (Get-Date) - $dirStartTime
        Write-Good "Found: $dirFileCount files | Time: $([math]::Round($dirTime.TotalSeconds,1))s"
    }
    catch {
        Write-Bad "Error scanning ${directory}: $($_.Exception.Message)"
    }
}

[System.IO.File]::WriteAllText($outputFile, $stringBuilder.ToString(), [System.Text.UTF8Encoding]::new($false))

$totalTime = (Get-Date) - $startTime

Write-Section "SCAN SUMMARY"

Write-Host "Time Taken        : $([math]::Round($totalTime.TotalMinutes,2)) min" -ForegroundColor White
Write-Host "Files Checked     : $totalFilesChecked" -ForegroundColor White
Write-Host "Matches Found     : $fileCount" -ForegroundColor Cyan
Write-Host "Output File       : $outputFile" -ForegroundColor Cyan

if (Test-Path $outputFile) {
    $lineCount = (Get-Content $outputFile | Measure-Object).Count
    Write-Info "Paths written: $lineCount"

    if ($fileCount -gt 0) {
        Write-Section "SAMPLE RESULTS"

        $samplePaths = Get-Content $outputFile | Select-Object -First 5

        foreach ($path in $samplePaths) {
            if (Test-Path $path) {
                $fileItem = Get-Item $path -ErrorAction SilentlyContinue
                if ($fileItem) {
                    $sizeMB = [math]::Round($fileItem.Length / 1MB, 2)

                    try {
                        $sig = Get-AuthenticodeSignature -FilePath $path -ErrorAction SilentlyContinue
                        if ($sig -and $sig.SignerCertificate -and ($sig.SignerCertificate.Subject -match 'manthe')) {
                            Write-Bad "[FLAGGED] $path ($sizeMB MB)"
                        } else {
                            Write-Good "$path ($sizeMB MB)"
                        }
                    }
                    catch {
                        Write-Good "$path ($sizeMB MB)"
                    }
                }
            }
        }

        Write-Section "AGGREGATE SIZE"

        $totalSize = 0
        $collectedFiles = Get-Content $outputFile

        foreach ($filePath in $collectedFiles) {
            if (Test-Path $filePath) {
                $fileItem = Get-Item $filePath -ErrorAction SilentlyContinue
                if ($fileItem) {
                    $totalSize += $fileItem.Length
                }
            }
        }

        $totalSizeMB = [math]::Round($totalSize / 1MB, 2)
        Write-Host "Total Size: $totalSizeMB MB" -ForegroundColor Cyan
    }
}
else {
    Write-Warn "No files found"
}

Write-Section "NEXT STEP"
Write-Good "Run YARA parser on: $outputFile"

Write-Host ""
Write-Host "Contact: @valor4.0" -ForegroundColor Gray
