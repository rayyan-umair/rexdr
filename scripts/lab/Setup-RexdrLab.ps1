<#
=============================================================================
REXDR v2 - Validation lab
Setup-RexdrLab.ps1 - Prepare an ISOLATED lab domain for detection validation

Author  : Rayyan Umair
Date    : 2026-12-08
Updated : 2026-12-31 - Creates svc-rexdr with the two groups it needs, and audits
          every event the detections read. Not yet run on a real domain.
Purpose : Creates the objects the emulation catalog expects on the lab
          domain controller: an OU, a low-privilege test user, a service
          account with an SPN (for the Kerberoasting footprint), a WinRM
          account for the runner, the account REXDR collects with
          (svc-rexdr), and auditing of the events REXDR reads.
          Run ONLY on a lab DC with no trust to production. Remove-RexdrLab.ps1
          deletes every object this creates.

Usage   : .\Setup-RexdrLab.ps1 -Domain lab.local
=============================================================================
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Domain,
    [SecureString] $RunnerPassword = (Read-Host -AsSecureString "Password for rexdr-val-runner"),
    [SecureString] $UserPassword   = (Read-Host -AsSecureString "Password for rexdr-val-user"),
    [SecureString] $CollectorPassword = (Read-Host -AsSecureString "Password for svc-rexdr")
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
Ensure-User "svc-rexdr"        $CollectorPassword "REXDR collection account (setup wizard). Lab only."
setspn -S "HTTP/rexdr-val-svc.$Domain" "rexdr-val-svc" | Out-Null

# The runner needs rights to add/remove the test user in groups and edit the lab OU ACL.
Add-ADGroupMember -Identity "Account Operators" -Members "rexdr-val-runner" -ErrorAction SilentlyContinue
dsacls $ou /G "$($Domain.Split('.')[0].ToUpper())\rexdr-val-runner:GA" | Out-Null

# Reading the Security log over WinRM takes both groups. No other rights.
foreach ($group in "Event Log Readers", "Remote Management Users") {
    Add-ADGroupMember -Identity $group -Members "svc-rexdr"
}
Add-ADGroupMember -Identity "Remote Management Users" -Members "rexdr-val-runner"

# Without this, the older audit categories in Group Policy override the settings below.
Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name SCENoApplyLegacyAuditPolicy -Value 1 -Type DWord

# Audit the events REXDR detections and control tests depend on.
auditpol /set /subcategory:"Logon" /success:enable /failure:enable | Out-Null
auditpol /set /subcategory:"Security Group Management" /success:enable | Out-Null
auditpol /set /subcategory:"Kerberos Service Ticket Operations" /success:enable /failure:enable | Out-Null
auditpol /set /subcategory:"Kerberos Authentication Service" /success:enable /failure:enable | Out-Null
auditpol /set /subcategory:"Credential Validation" /success:enable /failure:enable | Out-Null
auditpol /set /subcategory:"Special Logon" /success:enable | Out-Null
auditpol /set /subcategory:"User Account Management" /success:enable /failure:enable | Out-Null
auditpol /set /subcategory:"Audit Policy Change" /success:enable | Out-Null
auditpol /set /subcategory:"Authorization Policy Change" /success:enable | Out-Null
auditpol /set /subcategory:"Security System Extension" /success:enable | Out-Null
auditpol /set /subcategory:"Directory Service Changes" /success:enable | Out-Null

# Process creation with its command line, for the encoded-PowerShell rule (event 4688).
auditpol /set /subcategory:"Process Creation" /success:enable | Out-Null
$auditKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"
if (-not (Test-Path $auditKey)) { New-Item $auditKey -Force | Out-Null }
Set-ItemProperty $auditKey -Name ProcessCreationIncludeCmdLine_Enabled -Value 1 -Type DWord

Write-Host "REXDR lab ready in $ou. In REXDR's Setup, use the account svc-rexdr. For emulations, put rexdr-val-runner in VALIDATION_WINRM_USERNAME." -ForegroundColor Green
