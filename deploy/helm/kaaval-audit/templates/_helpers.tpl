{{- define "audit.name" -}}
{{- if or (hasPrefix "kube-" .Release.Namespace) (eq .Release.Namespace "default") -}}
{{- fail "use a dedicated audit namespace, never default or kube-*" -}}
{{- end -}}
{{- if gt (len .Release.Name) 46 -}}{{ fail "release name exceeds 46 characters" }}{{- end -}}
{{- printf "%s-audit" .Release.Name -}}
{{- end -}}

{{- define "audit.selector" -}}
app.kubernetes.io/name: kaaval-scanner
app.kubernetes.io/instance: {{ .Release.Name | quote }}
{{- end -}}
