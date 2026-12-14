<#
=============================================================================
REXDR v2 - Validation lab
Setup-RexdrLab.ps1 - Prepare an ISOLATED lab domain for detection validation

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : Creates the objects the emulation catalog expects on the lab
          domain controller: an OU, a low-privilege test user, a service
          account with an SPN (for the Kerberoasting footprint), a WinRM
          account for the runner, and auditing of the events REXDR reads.
          Run ONLY on a lab DC with no trust to production. Every object is
          prefixed rexdr- so Remove-RexdrLab.ps1 can clean up completely.

Usage   : .\Setup-RexdrLab.ps1 -Domain lab.local
=============================================================================
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Domain,
    [SecureString] $RunnerPassword = (Read-Host -AsSecureString "Password for rexdr-val-runner"),
    [SecureString] $UserPassword   = (Read-Host -AsSecureString "Password for rexdr-val-user")
)

$ErrorActionPreference = "Stop"
Import-Module ActiveDirectory

$dn = ($Domain.Split(".") | ForEach-Object { "DC=$_" }) -join ","
$ou = "OU=REXDR-Validation,$dn"

if (-not (Get-ADOrganizationalUnit -Filter "Name -eq 'REXDR-Validation'" -ErrorAction SilentlyContinue)) {
    New-ADOrganizationalUnit -Name "REXDR-Validation" -Path $dn -ProtectedFromAccidentalDeletion $false
}

function Ensure-User($name, $password, $description) {
    if (-not (Get-ADUser -Filter "SamAccountName -eq '$name'" -ErrorAction SilentlyContinue)) {
        New-ADUser -Name $name -SamAccountName $name -Path $ou -AccountPassword $password -Enabled $true `
                   -Description $description -PasswordNeverExpires $true
    }
}

Ensure-User "rexdr-val-runner" $RunnerPassword "REXDR validation runner (WinRM). Lab only."
Ensure-User "rexdr-val-user"   $UserPassword   "REXDR validation test user. Lab only."
Ensure-User "rexdr-val-svc"    $UserPassword   "REXDR validation service account with SPN. Lab only."
setspn -S "HTTP/rexdr-val-svc.$Domain" "rexdr-val-svc" | Out-Null

# The runner needs rights to add/remove the test user in groups and edit the lab OU ACL.
Add-ADGroupMember -Identity "Account Operators" -Members "rexdr-val-runner" -ErrorAction SilentlyContinue
dsacls $ou /G "$($Domain.Split('.')[0].ToUpper())\rexdr-val-runner:GA" | Out-Null

# Audit the events REXDR detections and control tests depend on.
auditpol /set /subcategory:"Logon" /success:enable /failure:enable | Out-Null
auditpol /set /subcategory:"Security Group Management" /success:enable | Out-Null
auditpol /set /subcategory:"Kerberos Service Ticket Operations" /success:enable /failure:enable | Out-Null
auditpol /set /subcategory:"Security System Extension" /success:enable | Out-Null
auditpol /set /subcategory:"Directory Service Changes" /success:enable | Out-Null

Write-Host "REXDR lab ready in $ou. Put rexdr-val-runner in VALIDATION_WINRM_USERNAME." -ForegroundColor Green
