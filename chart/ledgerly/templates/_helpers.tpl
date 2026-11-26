{{- define "ledgerly.labels" -}}
app.kubernetes.io/part-of: ledgerly
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
{{- end }}

{{- define "ledgerly.validate" -}}
{{- $mode := .Values.encryption.mode -}}
{{- if not (has $mode (list "none" "static" "envelope")) -}}
{{- fail (printf "encryption.mode must be none, static or envelope, not %q" $mode) -}}
{{- end -}}
{{- if and (eq $mode "static") (not .Values.encryption.staticKey) -}}
{{- fail "encryption.mode=static needs encryption.staticKey (generate one with: openssl rand -base64 32)" -}}
{{- end -}}
{{- end }}
