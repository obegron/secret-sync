{{- define "secret-sync-controller.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "secret-sync-controller.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- include "secret-sync-controller.name" . -}}
{{- end -}}
{{- end -}}

{{- define "secret-sync-controller.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "secret-sync-controller.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{/* Source mode and namespaced RBAC can only read one namespace. */}}
{{- define "secret-sync-controller.namespacedRBAC" -}}
{{- if or .Values.rbac.namespaced (eq .Values.controller.syncMode "source") -}}true{{- end -}}
{{- end -}}

{{/* Namespace to read sources from; empty means all namespaces (push mode only). */}}
{{- define "secret-sync-controller.sourceNamespace" -}}
{{- if .Values.controller.sourceNamespace -}}
{{- .Values.controller.sourceNamespace -}}
{{- else if include "secret-sync-controller.namespacedRBAC" . -}}
{{- .Release.Namespace -}}
{{- end -}}
{{- end -}}

{{/* Whether to mount a ServiceAccount token with the bridge audience. */}}
{{- define "secret-sync-controller.bridgeToken" -}}
{{- if and (eq .Values.controller.sourceProvider "bridge") .Values.controller.bridgeAudience -}}true{{- end -}}
{{- end -}}

{{- define "secret-sync-controller.httpPort" -}}
{{- .Values.controller.metricsBindAddress | splitList ":" | last -}}
{{- end -}}
