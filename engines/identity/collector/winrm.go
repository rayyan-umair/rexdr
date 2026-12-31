/*
rexdr - Active Directory Intelligence Engine
collector/winrm.go - WinRM client and AD event collection

Author  : Rayyan Umair
Date    : 2026-06-12
Updated : 2026-12-14 - Signs in with NTLM (encrypted over HTTP) instead of
          the library's default Basic authentication, which Windows
          refuses for domain accounts.
Purpose : Implements the WinRM connection client and Security event
          log collection scoped to AD-specific event IDs via
          PowerShell remoting.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Trust, but verify the keys."

--- Part of the REXDR platform. ---
*/

package main

import (
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"

	"github.com/masterzen/winrm"
)

type WinRMClient struct {
	client *winrm.Client
	target Target
}

// newNTLMClient signs in with NTLM, which Windows accepts for domain
// accounts. Over HTTPS (5986) it is NTLM inside TLS; over HTTP (5985) every
// message is NTLM-encrypted, because Windows refuses unencrypted WinRM
// traffic by default. Basic authentication - local accounts only, and only
// with AllowUnencrypted switched on - is never used.
func newNTLMClient(endpoint *winrm.Endpoint, username, password, domain string, useSSL bool) (*winrm.Client, error) {
	params := winrm.NewParameters("PT60S", "en-US", 153600)
	if useSSL {
		params.TransportDecorator = func() winrm.Transporter { return &winrm.ClientNTLM{} }
	} else {
		params.TransportDecorator = func() winrm.Transporter {
			enc, _ := winrm.NewEncryption("ntlm") // never fails for "ntlm"
			return enc
		}
	}
	return winrm.NewClientWithParameters(endpoint, qualifiedUser(username, domain), password, params)
}

// qualifiedUser writes the account as DOMAIN\name unless it already names
// its domain (CORP\name or name@corp.example), matching rexdr_core.accounts.
func qualifiedUser(username, domain string) string {
	domain = strings.Trim(domain, ".")
	if domain == "" || strings.ContainsAny(username, "\\@") {
		return username
	}
	return domain + "\\" + username
}

func newWinRMClient(target Target, cfg CollectorConfig) (*WinRMClient, error) {
	endpoint := winrm.NewEndpoint(
		target.IP, cfg.WinRMPort, cfg.UseSSL, cfg.UseSSL,
		nil, nil, nil, 0,
	)

	client, err := newNTLMClient(endpoint, cfg.Username, cfg.Password, cfg.Domain, cfg.UseSSL)
	if err != nil {
		return nil, fmt.Errorf("winrm client creation failed - target=%s error=%w", target.Name, err)
	}

	return &WinRMClient{client: client, target: target}, nil
}

// collectAdEvents returns the newest events, or, when since is set, those from
// that moment on. The caller keeps since between polls.
func collectAdEvents(client *WinRMClient, eventIDs []int, maxEvents int, since string) ([]map[string]interface{}, error) {
	idFilter := make([]string, len(eventIDs))
	for i, id := range eventIDs {
		idFilter[i] = strconv.Itoa(id)
	}
	idFilterStr := strings.Join(idFilter, ",")

	startTime := ""
	if since != "" {
		startTime = fmt.Sprintf("; StartTime=[datetime]'%s'", since)
	}

	psCommand := fmt.Sprintf(`
$ids = @(%s)
$events = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=$ids%s} -MaxEvents %d -ErrorAction SilentlyContinue |
ForEach-Object {
    $xml = [xml]$_.ToXml()
    $eventData = @{}
    if ($xml.Event.EventData) {
        $xml.Event.EventData.Data | ForEach-Object {
            if ($_.Name) { $eventData[$_.Name] = $_.'#text' }
        }
    }
    $utc = $_.TimeCreated.ToUniversalTime()   # see collectLog in the Windows harvester
    @{
        id              = $_.MachineName + '_' + $_.LogName + '_' + $_.RecordId + '_' + $utc.ToString('yyyyMMddHHmmssfff')
        event_id        = $_.Id
        time_created    = $utc.ToString('yyyy-MM-ddTHH:mm:ss.fff') + 'Z'
        computer        = $_.MachineName
        username        = $eventData['TargetUserName']
        target_username = $eventData['TargetUserName']
        service_name    = $eventData['ServiceName']
        encryption_type = $eventData['TicketEncryptionType']
        message         = $_.Message
        event_data      = $eventData
    }
}
$events | ConvertTo-Json -Depth 5 -Compress
`, idFilterStr, startTime, maxEvents)

	stdout, stderr, _, err := client.client.RunWithString(winrm.Powershell(psCommand), "")
	if err != nil {
		return nil, fmt.Errorf("winrm command failed - target=%s error=%w", client.target.Name, err)
	}

	if stderr != "" {
		log.Printf("WinRM stderr - target=%s stderr=%s", client.target.Name, stderr)
	}

	stdout = strings.TrimSpace(stdout)
	if stdout == "" || stdout == "null" {
		return []map[string]interface{}{}, nil
	}

	var events []map[string]interface{}

	if strings.HasPrefix(stdout, "[") {
		if err := json.Unmarshal([]byte(stdout), &events); err != nil {
			return nil, fmt.Errorf("json parse error - target=%s error=%w", client.target.Name, err)
		}
	} else {
		var single map[string]interface{}
		if err := json.Unmarshal([]byte(stdout), &single); err != nil {
			return nil, fmt.Errorf("json parse single error - target=%s error=%w", client.target.Name, err)
		}
		events = []map[string]interface{}{single}
	}

	return events, nil
}
