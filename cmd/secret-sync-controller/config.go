package main

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

type runtimeConfig struct {
	syncMode               string
	sourceProvider         string
	logVerbose             bool
	logReconcileActions    bool
	kubeconfigSecretName   string
	kubeconfigSecretKey    string
	hostKubeconfig         string
	localKubeconfig        string
	hostAPIServer          string
	hostTokenFile          string
	hostCAFile             string
	podNamespace           string
	sourceNamespace        string
	targetNamespace        string
	defaultDeletePolicy    string
	metricsBindAddress     string
	resyncInterval         time.Duration
	pullNamespaceIsolation bool
	bridgeBaseURL          string
	bridgeTokenFile        string
	bridgeCAFile           string
	bridgePollInterval     time.Duration
	bridgeTrustIssuers     []string
	bridgeAllowedSubjects  map[string]struct{}
	bridgeAudience         string
	instanceID             string
	oidcProxyEnabled       bool
	oidcProxyBaseURL       string
}

// allowAllSubjects in BRIDGE_ALLOWED_SUBJECTS accepts any subject of a trusted issuer.
const allowAllSubjects = "*"

// pullsFromRemoteCluster reports whether pull mode reads from another cluster, in
// which case source and target namespaces may share a name.
func (c runtimeConfig) pullsFromRemoteCluster() bool {
	return c.sourceProvider == sourceProviderBridge || c.hostKubeconfig != "" || c.hostAPIServer != ""
}

func loadRuntimeConfig() (runtimeConfig, map[string]struct{}, error) {
	syncMode := strings.ToLower(strings.TrimSpace(envOrDefault("SYNC_MODE", modePush)))
	if syncMode != modePush && syncMode != modePull && syncMode != modeSource {
		return runtimeConfig{}, nil, fmt.Errorf("invalid SYNC_MODE %q (expected %q, %q or %q)", syncMode, modePush, modePull, modeSource)
	}

	sourceProvider := strings.ToLower(strings.TrimSpace(envOrDefault("SOURCE_PROVIDER", sourceProviderKubernetes)))
	if sourceProvider != sourceProviderKubernetes && sourceProvider != sourceProviderBridge {
		return runtimeConfig{}, nil, fmt.Errorf("invalid SOURCE_PROVIDER %q (expected %q or %q)", sourceProvider, sourceProviderKubernetes, sourceProviderBridge)
	}

	if sourceProvider == sourceProviderBridge && syncMode != modePull {
		return runtimeConfig{}, nil, errors.New("SOURCE_PROVIDER=bridge is only supported when SYNC_MODE=pull")
	}

	pullNamespaceIsolation, err := parseBoolEnv("PULL_NAMESPACE_ISOLATION", false)
	if err != nil {
		return runtimeConfig{}, nil, fmt.Errorf("invalid PULL_NAMESPACE_ISOLATION: %w", err)
	}
	if pullNamespaceIsolation && syncMode != modePull {
		return runtimeConfig{}, nil, errors.New("PULL_NAMESPACE_ISOLATION is only supported when SYNC_MODE=pull")
	}

	podNamespace := strings.TrimSpace(os.Getenv("POD_NAMESPACE"))
	sourceNamespace := strings.TrimSpace(os.Getenv("SOURCE_NAMESPACE"))
	if sourceNamespace == "" && (pullNamespaceIsolation || syncMode == modeSource) {
		sourceNamespace = podNamespace
	}

	if pullNamespaceIsolation && sourceNamespace == "" {
		return runtimeConfig{}, nil, errors.New("PULL_NAMESPACE_ISOLATION requires SOURCE_NAMESPACE (or POD_NAMESPACE)")
	}
	if pullNamespaceIsolation && podNamespace != "" && sourceNamespace != podNamespace {
		return runtimeConfig{}, nil, fmt.Errorf("PULL_NAMESPACE_ISOLATION requires SOURCE_NAMESPACE (%q) to match POD_NAMESPACE (%q)", sourceNamespace, podNamespace)
	}

	allowedTargetIDs, err := parseAllowedTargetIDs(os.Getenv("ALLOWED_SYNC_TARGETS"))
	if err != nil {
		return runtimeConfig{}, nil, fmt.Errorf("invalid ALLOWED_SYNC_TARGETS: %w", err)
	}

	defaultDeletePolicyRaw := envOrDefault("DEFAULT_DELETE_POLICY", "delete")
	defaultDeletePolicy := normalizeDeletePolicy(defaultDeletePolicyRaw)
	if defaultDeletePolicy == "" {
		return runtimeConfig{}, nil, fmt.Errorf("invalid DEFAULT_DELETE_POLICY %q (expected %q or %q)", defaultDeletePolicyRaw, "delete", "retain")
	}

	cfg := runtimeConfig{
		syncMode:               syncMode,
		sourceProvider:         sourceProvider,
		kubeconfigSecretName:   strings.TrimSpace(os.Getenv("KUBECONFIG_SECRET_NAME")),
		kubeconfigSecretKey:    envOrDefault("KUBECONFIG_SECRET_KEY", "config"),
		hostKubeconfig:         strings.TrimSpace(os.Getenv("HOST_KUBECONFIG")),
		localKubeconfig:        strings.TrimSpace(os.Getenv("LOCAL_KUBECONFIG")),
		hostAPIServer:          strings.TrimSpace(os.Getenv("HOST_API_SERVER")),
		hostTokenFile:          envOrDefault("HOST_TOKEN_FILE", "/var/run/secrets/kubernetes.io/serviceaccount/token"),
		hostCAFile:             envOrDefault("HOST_CA_FILE", "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"),
		podNamespace:           podNamespace,
		sourceNamespace:        sourceNamespace,
		targetNamespace:        strings.TrimSpace(os.Getenv("TARGET_NAMESPACE")),
		defaultDeletePolicy:    defaultDeletePolicy,
		metricsBindAddress:     envOrDefault("METRICS_BIND_ADDRESS", ":8080"),
		pullNamespaceIsolation: pullNamespaceIsolation,
		bridgeBaseURL:          strings.TrimSpace(os.Getenv("BRIDGE_BASE_URL")),
		bridgeTokenFile:        envOrDefault("BRIDGE_TOKEN_FILE", "/var/run/secrets/kubernetes.io/serviceaccount/token"),
		bridgeCAFile:           strings.TrimSpace(os.Getenv("BRIDGE_CA_FILE")),
		bridgeTrustIssuers:     splitCSV(os.Getenv("BRIDGE_TRUST_ISSUERS")),
		bridgeAllowedSubjects:  splitCSVSet(os.Getenv("BRIDGE_ALLOWED_SUBJECTS")),
		bridgeAudience:         strings.TrimSpace(os.Getenv("BRIDGE_AUDIENCE")),
		instanceID:             strings.TrimSpace(os.Getenv("INSTANCE_ID")),
		oidcProxyBaseURL:       strings.TrimSpace(os.Getenv("OIDC_PROXY_BASE_URL")),
	}

	cfg.logReconcileActions, err = parseBoolEnv("LOG_RECONCILE_ACTIONS", false)
	if err != nil {
		return runtimeConfig{}, nil, fmt.Errorf("invalid LOG_RECONCILE_ACTIONS: %w", err)
	}
	cfg.logVerbose, err = parseBoolEnv("LOG_VERBOSE", false)
	if err != nil {
		return runtimeConfig{}, nil, fmt.Errorf("invalid LOG_VERBOSE: %w", err)
	}
	cfg.oidcProxyEnabled, err = parseBoolEnv("OIDC_PROXY_ENABLED", false)
	if err != nil {
		return runtimeConfig{}, nil, fmt.Errorf("invalid OIDC_PROXY_ENABLED: %w", err)
	}
	cfg.bridgePollInterval, err = parseDurationEnv("BRIDGE_POLL_INTERVAL", 15*time.Second)
	if err != nil {
		return runtimeConfig{}, nil, fmt.Errorf("invalid BRIDGE_POLL_INTERVAL: %w", err)
	}
	if cfg.bridgePollInterval <= 0 {
		return runtimeConfig{}, nil, errors.New("BRIDGE_POLL_INTERVAL must be greater than zero")
	}

	cfg.resyncInterval, err = parseDurationEnv("RESYNC_INTERVAL", 10*time.Minute)
	if err != nil {
		return runtimeConfig{}, nil, fmt.Errorf("invalid RESYNC_INTERVAL: %w", err)
	}
	if cfg.resyncInterval < 0 {
		return runtimeConfig{}, nil, errors.New("RESYNC_INTERVAL must not be negative")
	}

	if cfg.syncMode == modeSource && len(cfg.bridgeTrustIssuers) > 0 && len(cfg.bridgeAllowedSubjects) == 0 {
		return runtimeConfig{}, nil, fmt.Errorf("BRIDGE_TRUST_ISSUERS requires BRIDGE_ALLOWED_SUBJECTS; without it every identity of the issuer could read the source secrets (set it to %q to allow that)", allowAllSubjects)
	}
	if _, ok := cfg.bridgeAllowedSubjects[allowAllSubjects]; ok {
		cfg.bridgeAllowedSubjects = nil
	}

	if cfg.targetNamespace == "" {
		cfg.targetNamespace = cfg.podNamespace
	}
	if (cfg.syncMode == modePull || cfg.syncMode == modeSource) && strings.TrimSpace(cfg.sourceNamespace) == "" {
		return runtimeConfig{}, nil, errors.New("SYNC_MODE=pull requires SOURCE_NAMESPACE; SYNC_MODE=source requires SOURCE_NAMESPACE or POD_NAMESPACE")
	}
	if cfg.syncMode == modePull && strings.TrimSpace(cfg.targetNamespace) == "" {
		return runtimeConfig{}, nil, errors.New("SYNC_MODE=pull requires TARGET_NAMESPACE or POD_NAMESPACE")
	}
	if cfg.syncMode == modePull && cfg.sourceProvider == sourceProviderBridge && cfg.bridgeBaseURL == "" {
		return runtimeConfig{}, nil, errors.New("SOURCE_PROVIDER=bridge requires BRIDGE_BASE_URL")
	}
	if cfg.syncMode == modePull && !cfg.pullsFromRemoteCluster() && cfg.sourceNamespace == cfg.targetNamespace {
		return runtimeConfig{}, nil, fmt.Errorf("invalid configuration: SOURCE_NAMESPACE and TARGET_NAMESPACE cannot be the same (%q) when running in pull mode on the same cluster", cfg.sourceNamespace)
	}
	if err := validateNamespace("POD_NAMESPACE", cfg.podNamespace); err != nil {
		return runtimeConfig{}, nil, err
	}
	if err := validateNamespace("SOURCE_NAMESPACE", cfg.sourceNamespace); err != nil {
		return runtimeConfig{}, nil, err
	}
	if err := validateNamespace("TARGET_NAMESPACE", cfg.targetNamespace); err != nil {
		return runtimeConfig{}, nil, err
	}

	return cfg, allowedTargetIDs, nil
}

func validateNamespace(name, namespace string) error {
	if namespace == "" {
		return nil
	}
	if errs := validation.IsDNS1123Label(namespace); len(errs) > 0 {
		return fmt.Errorf("invalid %s %q: %s", name, namespace, strings.Join(errs, ", "))
	}
	return nil
}

// The client-go default of 5 requests per second lets a rotated Secret wait for
// minutes behind a resync of a few hundred others.
const (
	clientQPS   = 50
	clientBurst = 100
)

// loadConfig loads kubeconfig, or the in-cluster config when it is empty.
func loadConfig(kubeconfig string) (*rest.Config, error) {
	if kubeconfig != "" {
		cfg, err := clientcmd.BuildConfigFromFlags("", kubeconfig)
		if err != nil {
			return nil, err
		}
		cfg.QPS, cfg.Burst = clientQPS, clientBurst
		return cfg, nil
	}
	cfg, err := rest.InClusterConfig()
	if err != nil {
		return nil, fmt.Errorf("no kubeconfig provided and in-cluster config failed (set LOCAL_KUBECONFIG to run outside a cluster): %w", err)
	}
	cfg.QPS, cfg.Burst = clientQPS, clientBurst
	return cfg, nil
}

func loadHostPullConfig(hostAPIServer, tokenFile, caFile string) (*rest.Config, error) {
	if strings.TrimSpace(tokenFile) == "" {
		return nil, errors.New("HOST_TOKEN_FILE is required when HOST_KUBECONFIG is not set")
	}

	tokenBytes, err := os.ReadFile(tokenFile)
	if err != nil {
		return nil, fmt.Errorf("read HOST_TOKEN_FILE %q: %w", tokenFile, err)
	}
	token := strings.TrimSpace(string(tokenBytes))
	if token == "" {
		return nil, fmt.Errorf("HOST_TOKEN_FILE %q is empty", tokenFile)
	}

	return &rest.Config{
		Host:            hostAPIServer,
		QPS:             clientQPS,
		Burst:           clientBurst,
		BearerToken:     token,
		BearerTokenFile: tokenFile,
		TLSClientConfig: rest.TLSClientConfig{
			CAFile: caFile,
		},
	}, nil
}

func envOrDefault(name, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return fallback
}

func parseBoolEnv(name string, fallback bool) (bool, error) {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return fallback, nil
	}

	switch strings.ToLower(raw) {
	case "1", "true", "t", "yes", "y", "on":
		return true, nil
	case "0", "false", "f", "no", "n", "off":
		return false, nil
	default:
		return false, fmt.Errorf("unsupported boolean value %q", raw)
	}
}

func parseDurationEnv(name string, fallback time.Duration) (time.Duration, error) {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return fallback, nil
	}
	return time.ParseDuration(raw)
}

func splitCSV(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	result := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		result = append(result, part)
	}
	return result
}

func splitCSVSet(raw string) map[string]struct{} {
	parts := splitCSV(raw)
	if len(parts) == 0 {
		return nil
	}
	result := make(map[string]struct{}, len(parts))
	for _, part := range parts {
		result[part] = struct{}{}
	}
	return result
}

func normalizeDeletePolicy(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "retain":
		return "retain"
	case "delete":
		return "delete"
	default:
		return ""
	}
}

func namespaceOrAll(ns string) string {
	if strings.TrimSpace(ns) == "" {
		return metav1.NamespaceAll
	}
	return ns
}
