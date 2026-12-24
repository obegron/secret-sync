package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func bridgeController(t *testing.T, client *fake.Clientset, body func() []byte) *controller {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(body())
	}))
	t.Cleanup(server.Close)
	return &controller{
		localClient:      client,
		bridgeHTTPClient: server.Client(),
		cfg: runtimeConfig{
			syncMode:            modePull,
			sourceProvider:      sourceProviderBridge,
			targetNamespace:     "target-ns",
			defaultDeletePolicy: "delete",
			bridgeBaseURL:       server.URL,
		},
	}
}

func TestSyncBridgePullDeletesDespiteOtherFailures(t *testing.T) {
	broken := sourceSecret(`not-json`)
	broken.Name = "broken"
	good := sourceSecret(``)
	good.Name = "good"

	served := []*corev1.Secret{broken, good}
	client := fake.NewSimpleClientset()
	ctrl := bridgeController(t, client, func() []byte {
		list := bridgeSecretList{Items: []bridgeSecret{}}
		for _, secret := range served {
			list.Items = append(list.Items, bridgeSecretFromCore(secret))
		}
		raw, _ := json.Marshal(list)
		return raw
	})
	tracker := newSourceTracker()

	if err := ctrl.syncBridgePull(context.Background(), tracker); err == nil {
		t.Fatal("syncBridgePull() expected error for the broken secret")
	}
	if !secretExists(t, client, "target-ns", "good") {
		t.Fatal("good secret was not synced")
	}

	served = []*corev1.Secret{broken}
	_ = ctrl.syncBridgePull(context.Background(), tracker)
	if secretExists(t, client, "target-ns", "good") {
		t.Fatal("copy of the deleted source still exists")
	}
}

func TestSyncBridgePullRejectsUnrelatedJSON(t *testing.T) {
	body := `{"items":[{"namespace":"source-ns","name":"good","labels":{"` + labelSyncEnabled + `":"true"},"type":"Opaque"}]}`
	client := fake.NewSimpleClientset()
	ctrl := bridgeController(t, client, func() []byte { return []byte(body) })
	tracker := newSourceTracker()
	if err := ctrl.syncBridgePull(context.Background(), tracker); err != nil {
		t.Fatalf("syncBridgePull() error = %v", err)
	}

	body = `{"status":"ok"}`
	if err := ctrl.syncBridgePull(context.Background(), tracker); err == nil {
		t.Fatal("syncBridgePull() expected error for a response without items")
	}
	if !secretExists(t, client, "target-ns", "good") {
		t.Fatal("unrelated response caused a delete")
	}
}

func TestBridgePullAllowsSourceNamespaceName(t *testing.T) {
	ctrl := &controller{cfg: runtimeConfig{syncMode: modePull, sourceProvider: sourceProviderBridge}}
	src := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "s"}}
	if err := ctrl.validatePullTarget(src, syncTarget{Kind: targetKindCluster, Namespace: "app"}); err != nil {
		t.Fatalf("validatePullTarget() error = %v", err)
	}
}
