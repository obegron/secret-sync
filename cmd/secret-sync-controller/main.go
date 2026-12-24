package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os/signal"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"secret-sync-controller/internal/auth"
)

var Version = "dev"

const (
	controllerName = "secret-sync-controller"
	modePush       = "push"
	modePull       = "pull"
	modeSource     = "source"

	sourceProviderKubernetes = "kubernetes"
	sourceProviderBridge     = "bridge"

	labelSyncEnabled = "obegron.github.io/secret-sync-enabled"
	annSyncTargets   = "obegron.github.io/secret-sync-targets"
	annDeletePolicy  = "obegron.github.io/delete-policy"

	annManagedBy = "obegron.github.io/managed-by"
	annSourceRef = "obegron.github.io/source"
	annChecksum  = "obegron.github.io/checksum"
	annTargetRef = "obegron.github.io/target"

	// labelInstance marks copies with the installation that made them.
	labelInstance = "obegron.github.io/secret-sync-instance"

	targetKindCluster = "cluster"

	eventReasonConfigInvalid = "SyncConfigInvalid"
	eventReasonTargetBlocked = "SyncTargetBlocked"
	eventReasonTargetOwned   = "SyncTargetOwnershipConflict"
	eventReasonTargetMissing = "SyncTargetNamespaceMissing"
	eventReasonCreated       = "SyncCreated"
	eventReasonUpdated       = "SyncUpdated"
)

type controller struct {
	hostClient       kubernetes.Interface
	localClient      kubernetes.Interface
	cfg              runtimeConfig
	allowedTargetIDs map[string]struct{}
	startedAt        time.Time
	ready            atomic.Bool
	metrics          metricsState
	bridgeVerifier   *auth.Verifier
	instanceID       string
	warnings         warningLimiter
	failing          keySet
	bridgeHTTPClient *http.Client
	oidcProxyClient  *http.Client
}

func main() {
	log.Printf("starting %s version %s", controllerName, Version)

	cfg, allowedTargetIDs, err := loadRuntimeConfig()
	if err != nil {
		log.Fatal(err)
	}

	credentials := newFileWatch(credentialFiles(cfg))
	hostClient, localClient, err := buildClients(cfg)
	if err != nil {
		log.Fatal(err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	c := &controller{
		hostClient:       hostClient,
		localClient:      localClient,
		cfg:              cfg,
		allowedTargetIDs: allowedTargetIDs,
		startedAt:        time.Now(),
	}
	if cfg.syncMode == modeSource && len(cfg.bridgeTrustIssuers) > 0 {
		c.bridgeVerifier, err = auth.NewVerifier(cfg.bridgeTrustIssuers, cfg.bridgeAllowedSubjects, cfg.bridgeAudience)
		if err != nil {
			log.Fatalf("build bridge verifier: %v", err)
		}
	}
	if cfg.syncMode == modePull && cfg.sourceProvider == sourceProviderBridge {
		c.bridgeHTTPClient, err = newBridgeHTTPClient(cfg.bridgeCAFile, cfg.bridgeTokenFile)
		if err != nil {
			log.Fatalf("build bridge client: %v", err)
		}
	}
	if cfg.oidcProxyEnabled {
		c.oidcProxyClient, err = newOIDCProxyClient()
		if err != nil {
			log.Fatalf("build OIDC proxy client: %v", err)
		}
	}
	if cfg.syncMode != modeSource {
		c.instanceID, err = resolveInstanceID(cfg, serviceAccountTokenFile)
		if err != nil {
			log.Printf("warning: copies orphaned while the controller is down will not be cleaned up; set INSTANCE_ID to a unique value: %v", err)
		}
	}
	if c.bridgeVerifier != nil && cfg.bridgeAudience == "" {
		log.Printf("warning: BRIDGE_AUDIENCE is not set; tokens issued for other services are accepted")
	}
	if cfg.syncMode == modePush && len(allowedTargetIDs) == 0 {
		log.Printf("warning: ALLOWED_SYNC_TARGETS is not set; anyone who can edit Secrets in a source namespace can create Secrets in every namespace except kube-*")
	}
	if cfg.sourceProvider == sourceProviderBridge && strings.HasPrefix(cfg.bridgeBaseURL, "http://") {
		log.Printf("warning: BRIDGE_BASE_URL uses http; secrets and tokens are sent unencrypted")
	}
	if cfg.syncMode == modeSource && c.bridgeVerifier == nil {
		log.Printf("warning: BRIDGE_TRUST_ISSUERS is not set; all source requests will be rejected")
	}
	log.Printf("config mode=%s sourceProvider=%s sourceNamespace=%q targetNamespace=%q deletePolicy=%s resyncInterval=%s allowedTargets=%d",
		cfg.syncMode, cfg.sourceProvider, cfg.sourceNamespace, cfg.targetNamespace, cfg.defaultDeletePolicy, cfg.resyncInterval, len(allowedTargetIDs))

	go credentials.run(ctx, credentialCheckInterval, stop)

	httpDone := make(chan error, 1)
	go func() {
		err := c.serveHTTP(ctx)
		stop() // without probes and endpoints there is no point in running on
		httpDone <- err
	}()
	c.run(ctx)
	stop()
	if err := <-httpDone; err != nil {
		log.Fatalf("http server failed: %v", err)
	}
}

// buildClients returns the host client and, except in source mode, the client
// for the cluster the controller runs in.
func buildClients(cfg runtimeConfig) (host, local kubernetes.Interface, err error) {
	var hostRest *rest.Config
	switch {
	case cfg.hostKubeconfig != "":
		hostRest, err = loadConfig(cfg.hostKubeconfig)
	case cfg.syncMode == modePull && cfg.sourceProvider == sourceProviderKubernetes && cfg.hostAPIServer != "":
		hostRest, err = loadHostPullConfig(cfg.hostAPIServer, cfg.hostTokenFile, cfg.hostCAFile)
	default:
		hostRest, err = loadConfig(cfg.localKubeconfig)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("load host config: %w", err)
	}
	host, err = kubernetes.NewForConfig(hostRest)
	if err != nil {
		return nil, nil, fmt.Errorf("build host client: %w", err)
	}
	if cfg.syncMode == modeSource {
		return host, nil, nil
	}

	localRest, err := loadConfig(cfg.localKubeconfig)
	if err != nil {
		return nil, nil, fmt.Errorf("load local config: %w", err)
	}
	local, err = kubernetes.NewForConfig(localRest)
	if err != nil {
		return nil, nil, fmt.Errorf("build local client: %w", err)
	}
	return host, local, nil
}

func (c *controller) run(ctx context.Context) {
	if c.cfg.syncMode == modeSource {
		c.runSource(ctx)
		return
	}
	if c.cfg.syncMode == modePull {
		if c.cfg.sourceProvider == sourceProviderBridge {
			c.runPullBridge(ctx)
			return
		}
		c.runPull(ctx)
		return
	}
	c.runPush(ctx)
}

func (c *controller) runSource(ctx context.Context) {
	c.ready.Store(true)
	<-ctx.Done()
}

func (c *controller) httpHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", c.handleHealthz)
	mux.HandleFunc("GET /readyz", c.handleReadyz)
	mux.HandleFunc("GET /version", c.handleVersion)
	mux.HandleFunc("GET /status", c.handleStatus)
	mux.HandleFunc("GET /metrics", c.handleMetrics)
	mux.HandleFunc("GET /bridge/v1/secrets", c.handleBridgeList)
	mux.HandleFunc("GET /vcluster/v1/kubeconfig", c.handleVClusterKubeconfig)
	mux.HandleFunc("GET /.well-known/openid-configuration", c.handleOIDCConfigProxy)
	mux.HandleFunc("GET /openid/v1/jwks", c.handleJWKSProxy)
	return mux
}

// serveHTTP blocks until ctx is done and in-flight requests have finished, or
// until the server fails.
func (c *controller) serveHTTP(ctx context.Context) error {
	server := &http.Server{
		Addr:              c.cfg.metricsBindAddress,
		Handler:           c.httpHandler(),
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	failed := make(chan error, 1)
	go func() { failed <- server.ListenAndServe() }()
	log.Printf("http server listening on %s", c.cfg.metricsBindAddress)

	select {
	case err := <-failed:
		c.ready.Store(false)
		return err
	case <-ctx.Done():
	}

	c.ready.Store(false)
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := server.Shutdown(shutdownCtx); err != nil {
		log.Printf("http server shutdown failed: %v", err)
	}
	return nil
}
