<#
=============================================================================
REXDR v2 - Validation lab
Remove-RexdrLab.ps1 - Remove every object Setup-RexdrLab.ps1 created

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : Deletes the rexdr- and svc-rexdr users, the SPN and the REXDR-Validation OU,
          and removes the runner from Account Operators. Audit policy is
          left as configured, since weakening it is never a safe default.

Usage   : .\Remove-RexdrLab.ps1 -Domain lab.local
=============================================================================
#>

[CmdletBinding(SupportsShouldProcess)]
param([Parameter(Mandatory)] [string] $Domain)

$ErrorActionPreference = "Continue"
Import-Module ActiveDirectory

$dn = ($Domain.Split(".") | ForEach-Object { "DC=$_" }) -join ","
Remove-ADGroupMember -Identity "Account Operators" -Members "rexdr-val-runner" -Confirm:$false -ErrorAction SilentlyContinue
setspn -D "HTTP/rexdr-val-svc.$Domain" "rexdr-val-svc" | Out-Null
foreach ($name in "rexdr-val-runner", "rexdr-val-user", "rexdr-val-svc", "svc-rexdr") {
    Get-ADUser -Filter "SamAccountName -eq '$name'" | Remove-ADUser -Confirm:$false
}
Get-ADOrganizationalUnit -Filter "Name -eq 'REXDR-Validation'" -SearchBase $dn |
    Remove-ADOrganizationalUnit -Recursive -Confirm:$false
Write-Host "REXDR lab objects removed." -ForegroundColor Green
