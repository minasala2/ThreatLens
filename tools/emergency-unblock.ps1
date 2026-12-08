# Emergency unblock: removes EVERY block Threatifier put on this computer, without the app.
# Use it if a website stays blocked and Threatifier cannot fix it (not running, not admin, broken).
# What it does:
#   1. deletes the URLBlocklist policy of Edge and Chrome (the "Your organization doesn't allow" page);
#   2. removes the Threatifier section from the hosts file (only the part between its markers);
#   3. clears the Windows DNS cache.
# It does NOT change Threatifier's own list: sites still on the Blocked page are blocked again the
# next time Threatifier starts as administrator. Unblock them there too if you want them free.

$ErrorActionPreference = "Continue"
$keys = @(
    "HKLM:\SOFTWARE\Policies\Google\Chrome\URLBlocklist",
    "HKLM:\SOFTWARE\Policies\Microsoft\Edge\URLBlocklist"
)
foreach ($k in $keys) {
    if (Test-Path $k) { Remove-Item -Path $k -Recurse -Force; Write-Host "Removed browser block list: $k" }
    else { Write-Host "No browser block list at: $k" }
}

$hosts = Join-Path $env:SystemRoot "System32\drivers\etc\hosts"
$lines = Get-Content -Path $hosts
$out = New-Object System.Collections.Generic.List[string]
$inside = $false
foreach ($line in $lines) {
    if ($line.Trim() -eq "# >>> Threatifier blocklist (managed automatically, do not edit) >>>") { $inside = $true; continue }
    if ($line.Trim() -eq "# <<< Threatifier blocklist <<<") { $inside = $false; continue }
    if (-not $inside) { $out.Add($line) }
}
Set-Content -Path $hosts -Value $out -Encoding ASCII
Write-Host "Removed the Threatifier section from the hosts file."

ipconfig /flushdns | Out-Null
Write-Host ""
Write-Host "Done. Close ALL browser windows and open them again (or open chrome://policy and click Reload policies)."
