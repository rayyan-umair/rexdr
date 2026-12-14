/*
rexdr - Active Directory Intelligence Engine
collector/targets.go - Domain controller target loading

Author  : Rayyan Umair
Date    : 2026-06-18
Updated : 2026-12-13 - A target marked role: domain_controller (the setup
          wizard writes this) counts as a domain controller whatever its name.
Purpose : Loads targets.yaml and filters to domain controller targets
          only - identified by role: domain_controller, or by "DC" in the
          target name, the naming convention used across the REXDR config.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Trust, but verify the keys."

--- Part of the REXDR platform. ---
*/

package main

import (
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

type Target struct {
	Name        string `yaml:"name"`
	IP          string `yaml:"ip"`
	Method      string `yaml:"method"`
	Credentials string `yaml:"credentials"`
	Priority    string `yaml:"priority"`
	Enabled     bool   `yaml:"enabled"`
	Role        string `yaml:"role"`
}

type TargetsFile struct {
	Targets []Target `yaml:"targets"`
}

func loadDCTargets(path string) ([]Target, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("could not read targets file - path=%s error=%w", path, err)
	}

	var tf TargetsFile
	if err := yaml.Unmarshal(data, &tf); err != nil {
		return nil, fmt.Errorf("could not parse targets file - path=%s error=%w", path, err)
	}

	var dcTargets []Target
	for _, t := range tf.Targets {
		if t.Enabled && (t.Role == "domain_controller" || strings.Contains(strings.ToUpper(t.Name), "DC")) {
			dcTargets = append(dcTargets, t)
		}
	}

	if len(dcTargets) == 0 {
		return nil, fmt.Errorf("no enabled domain controller targets found in %s", path)
	}

	return dcTargets, nil
}
