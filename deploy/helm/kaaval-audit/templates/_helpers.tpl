{{- define "audit.name" -}}
{{- if or (hasPrefix "kube-" .Release.Namespace) (hasPrefix "openshift-" .Release.Namespace) (eq .Release.Namespace "openshift") (eq .Release.Namespace "default") -}}
{{- fail "use a dedicated audit namespace, outside default, kube-* and OpenShift system projects" -}}
{{- end -}}
{{- if gt (len .Release.Name) 46 -}}{{ fail "release name exceeds 46 characters" }}{{- end -}}
{{- printf "%s-audit" .Release.Name -}}
{{- end -}}

{{- define "audit.selector" -}}
app.kubernetes.io/name: kaaval-scanner
app.kubernetes.io/instance: {{ .Release.Name | quote }}
{{- end -}}
