{{- /*
REXDR v2 - Helm chart
_helpers.tpl - Shared template pieces

Author  : Rayyan Umair
Date    : 2026-12-09
Purpose : The /config volume and its mount (used by every Deployment and
          DaemonSet), the ConfigMap key for a config path, and the site's
          own config files from values.
*/ -}}

{{- define "rexdr.configKey" -}}
{{ . | replace "/" "__" }}
{{- end }}

{{- define "rexdr.siteConfig" -}}
{{- $c := .Values.config | default dict }}
{{- if $c.targets }}targets.yaml: {{ $c.targets | quote }}{{ "\n" }}{{ end }}
{{- if $c.zones }}zones.yaml: {{ $c.zones | quote }}{{ "\n" }}{{ end }}
{{- if $c.tenants }}tenants.yaml: {{ $c.tenants | quote }}{{ "\n" }}{{ end }}
{{- if $c.validationLab }}validation/lab.yaml: {{ $c.validationLab | quote }}{{ "\n" }}{{ end }}
{{- end }}

{{- define "rexdr.configVolume" -}}
- name: config
  configMap:
    name: rexdr-config
    items:
      {{- range $path, $_ := .Files.Glob "files/config/**" }}
      {{- if not (hasSuffix ".example" $path) }}
      {{- $rel := trimPrefix "files/config/" $path }}
      - {key: {{ include "rexdr.configKey" $rel }}, path: {{ $rel }}}
      {{- end }}
      {{- end }}
      {{- range $file, $_ := include "rexdr.siteConfig" . | fromYaml }}
      - {key: {{ include "rexdr.configKey" $file }}, path: {{ $file }}}
      {{- end }}
{{- end }}

{{- define "rexdr.configChecksum" -}}
{{- $all := include "rexdr.siteConfig" . }}
{{- range $path, $_ := .Files.Glob "files/config/**" }}{{ $all = printf "%s|%s|%s" $all $path ($.Files.Get $path) }}{{ end }}
{{- $all | sha256sum }}
{{- end }}
