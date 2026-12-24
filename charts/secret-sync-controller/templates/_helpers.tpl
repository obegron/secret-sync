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

{{/* Fail at install time instead of in a crash loop. */}}
{{- define "secret-sync-controller.validate" -}}
{{- $c := .Values.controller -}}
{{- if and (eq $c.syncMode "pull") (not $c.sourceNamespace) -}}
{{- fail "controller.sourceNamespace is required when controller.syncMode=pull" -}}
{{- end -}}
{{- if and (eq $c.sourceProvider "bridge") (ne $c.syncMode "pull") -}}
{{- fail "controller.sourceProvider=bridge requires controller.syncMode=pull" -}}
{{- end -}}
{{- if and (eq $c.sourceProvider "bridge") (not $c.bridgeBaseURL) -}}
{{- fail "controller.bridgeBaseURL is required when controller.sourceProvider=bridge" -}}
{{- end -}}
{{- if and (eq $c.syncMode "source") $c.bridgeTrustIssuers (not $c.bridgeAllowedSubjects) -}}
{{- fail "controller.bridgeAllowedSubjects is required with controller.bridgeTrustIssuers" -}}
{{- end -}}
{{- if and $c.hostKubeconfig $c.hostKubeconfigSecret.name -}}
{{- fail "set either controller.hostKubeconfig or controller.hostKubeconfigSecret.name, not both" -}}
{{- end -}}
{{- if and (ne $c.syncMode "source") (gt (int .Values.replicaCount) 1) -}}
{{- fail "replicaCount must be at most 1 in push and pull mode; there is no leader election" -}}
{{- end -}}
{{- end -}}

{{/* Whether to mount a ServiceAccount token with the bridge audience. */}}
{{- define "secret-sync-controller.bridgeToken" -}}
{{- if and (eq .Values.controller.sourceProvider "bridge") .Values.controller.bridgeAudience -}}true{{- end -}}
{{- end -}}

{{- define "secret-sync-controller.httpPort" -}}
{{- .Values.controller.metricsBindAddress | splitList ":" | last -}}
{{- end -}}
