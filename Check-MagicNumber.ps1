param (
    [string]$FilePath
)

# ==============================
# Banner caso parâmetro ausente
# ==============================
if (-not $FilePath) {
    Write-Host ""
    Write-Host "Retorna o tipo de arquivo recebido como parâmetro. | Alexandre Pinheiro" -ForegroundColor Cyan
    Write-Host ""
    Write-Host 'Uso Ex: Check-MagicNumber.ps1 "C:\Downloads\imagem.jpg"' -ForegroundColor Yellow
    Write-Host ""
    exit
}

# ==============================
# Validação de existência
# ==============================
if (-not (Test-Path $FilePath)) {
    Write-Host "Arquivo não encontrado." -ForegroundColor Red
    exit
}

$extension = [System.IO.Path]::GetExtension($FilePath).ToLower()

# Lê os primeiros 64 bytes
try {
    $bytes = Get-Content -Path $FilePath -Encoding Byte -TotalCount 64 -ErrorAction Stop
} catch {
    Write-Host "Erro ao ler o arquivo." -ForegroundColor Red
    exit
}

$hex = ($bytes | ForEach-Object { $_.ToString("X2") }) -join " "

Write-Host ""
Write-Host "Arquivo analisado: $FilePath"
Write-Host "Extensão declarada: $extension"
Write-Host "Magic Number: $($hex.Substring(0, [Math]::Min(11, $hex.Length)))"
Write-Host ""

# ==============================
# Base de assinaturas
# ==============================
$signatures = @{
    "4D 5A"        = "Portable Executable (EXE/DLL/SYS/OCX/SCR/CPL)"
    "7F 45 4C 46"  = "ELF Executable (Linux)"
    "FF D8 FF"     = "JPEG"
    "89 50 4E 47"  = "PNG"
    "25 50 44 46"  = "PDF"
    "50 4B 03 04"  = "ZIP / Office / JAR"
}

$detectedType = "Desconhecido"

foreach ($sig in $signatures.Keys) {
    if ($hex.StartsWith($sig)) {
        $detectedType = $signatures[$sig]
        break
    }
}

# Tratamento especial para scripts
$scriptExtensions = @(".ps1", ".bat", ".cmd", ".vbs", ".js")

if ($scriptExtensions -contains $extension) {
    $detectedType = "Script interpretado (não possui magic number binário padronizado)"
}

Write-Host "Tipo detectado: $detectedType" -ForegroundColor Green

# ==============================
# Alertas de inconsistência
# ==============================
if ($extension -match "\.exe|\.dll|\.sys|\.ocx|\.scr|\.cpl|\.com" -and $detectedType -notmatch "Portable Executable") {
    Write-Host "ALERTA: Extensão indica executável, mas assinatura não corresponde!" -ForegroundColor Red
}

if ($scriptExtensions -contains $extension -and $hex.StartsWith("4D 5A")) {
    Write-Host "ALERTA: Script pode estar mascarando um executável PE!" -ForegroundColor Red
}

Write-Host ""