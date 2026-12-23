package main

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

// TestStartupCleansUpOrphanedCopies syncs with one controller, changes things
// while none is running, and checks what a restarted controller does.
func TestStartupCleansUpOrphanedCopies(t *testing.T) {
	const both = `[{"kind":"cluster","namespace":"a"},{"kind":"cluster","namespace":"b"}]`
	tests := []struct {
		name      string
		policy    string
		whileDown func(t *testing.T, local, host *fake.Clientset, src *corev1.Secret)
		restart   func(*controller)
		wantA     bool
		wantB     bool
	}{
		{
			name:      "source deleted",
			whileDown: deleteSource,
		},
		{
			name:   "source deleted with retain",
			policy: "retain", whileDown: deleteSource,
			wantA: true, wantB: true,
		},
		{
			name: "target dropped",
			whileDown: func(t *testing.T, local, _ *fake.Clientset, src *corev1.Secret) {
				src.Annotations[annSyncTargets] = `[{"kind":"cluster","namespace":"a"}]`
				updateSecret(t, local, src)
			},
			wantA: true,
		},
		{
			name:      "nothing changed",
			whileDown: func(*testing.T, *fake.Clientset, *fake.Clientset, *corev1.Secret) {},
			wantA:     true, wantB: true,
		},
		{
			name:      "copies of another installation",
			whileDown: deleteSource,
			restart:   func(c *controller) { c.instanceID = "other" },
			wantA:     true, wantB: true,
		},
		{
			name:      "source outside the watched namespace",
			whileDown: deleteSource,
			restart:   func(c *controller) { c.cfg.sourceNamespace = "elsewhere" },
			wantA:     true, wantB: true,
		},
		{
			name: "copy duplicated by hand",
			whileDown: func(t *testing.T, local, host *fake.Clientset, src *corev1.Secret) {
				deleteSource(t, local, host, src)
				dup := getSecret(t, host, "a", src.Name)
				if err := host.CoreV1().Secrets("a").Delete(context.Background(), dup.Name, metav1.DeleteOptions{}); err != nil {
					t.Fatal(err)
				}
				dup.Annotations[annTargetRef] = "original/" + dup.Name
				if _, err := host.CoreV1().Secrets("a").Create(context.Background(), dup, metav1.CreateOptions{}); err != nil {
					t.Fatal(err)
				}
			},
			wantA: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			local, host := fake.NewSimpleClientset(), fake.NewSimpleClientset()
			src := sourceSecret(both)
			if tt.policy != "" {
				src.Annotations[annDeletePolicy] = tt.policy
			}
			if _, err := local.CoreV1().Secrets(src.Namespace).Create(context.Background(), src, metav1.CreateOptions{}); err != nil {
				t.Fatal(err)
			}

			first := pushController(host, local)
			first.instanceID = "mine"
			stop := startPush(t, first)
			eventually(t, "initial copies", func() bool {
				return secretExists(t, host, "a", src.Name) && secretExists(t, host, "b", src.Name)
			})
			stop()

			tt.whileDown(t, local, host, src.DeepCopy())

			second := pushController(host, local)
			second.instanceID = "mine"
			if tt.restart != nil {
				tt.restart(second)
			}
			stop = startPush(t, second)
			check := func() bool {
				return secretExists(t, host, "a", src.Name) == tt.wantA && secretExists(t, host, "b", src.Name) == tt.wantB
			}
			eventually(t, "expected copies after restart", check)
			time.Sleep(50 * time.Millisecond) // nothing more may be deleted
			stop()
			if !check() {
				t.Fatal("copies changed after reaching the expected state")
			}
		})
	}
}

func TestRetainedCopyIsReleased(t *testing.T) {
	ctx := context.Background()
	client := fake.NewSimpleClientset()
	ctrl := pushController(client, client)
	ctrl.instanceID = "mine"
	tracker := newSourceTracker()
	src := sourceSecret(`[{"kind":"cluster","namespace":"a"},{"kind":"cluster","namespace":"b"}]`)
	if err := ctrl.syncSource(ctx, ctrl.pushSync(), tracker, sourceKey(src), src); err != nil {
		t.Fatal(err)
	}

	changed := src.DeepCopy()
	changed.Annotations[annSyncTargets] = `[{"kind":"cluster","namespace":"a"}]`
	changed.Annotations[annDeletePolicy] = "retain"
	if err := ctrl.syncSource(ctx, ctrl.pushSync(), tracker, sourceKey(src), changed); err != nil {
		t.Fatal(err)
	}
	if _, ok := getSecret(t, client, "b", src.Name).Labels[labelInstance]; ok {
		t.Error("retained copy still has the instance label")
	}
	kept := getSecret(t, client, "a", src.Name)
	if kept.Labels[labelInstance] != "mine" || kept.Annotations[annDeletePolicy] != "retain" {
		t.Errorf("active copy metadata = %v %v", kept.Labels, kept.Annotations)
	}
}

func TestMetadataUpdateDoesNotRecreateImmutableCopy(t *testing.T) {
	ctx := context.Background()
	client := fake.NewSimpleClientset()
	ctrl := pushController(client, client) // no instance ID, like copies from older versions
	immutable := true
	src := sourceSecret(`[{"kind":"cluster","namespace":"a"}]`)
	src.Immutable = &immutable
	if err := ctrl.reconcile(ctx, src); err != nil {
		t.Fatal(err)
	}
	ctrl.instanceID = "mine"
	if err := ctrl.reconcile(ctx, src); err != nil {
		t.Fatal(err)
	}
	if got := ctrl.metrics.syncRecreatedTotal.Load(); got != 0 {
		t.Errorf("syncRecreatedTotal = %d, want 0", got)
	}
	if got := getSecret(t, client, "a", src.Name).Labels[labelInstance]; got != "mine" {
		t.Errorf("instance label = %q, want mine", got)
	}
}

func TestResolveInstanceID(t *testing.T) {
	tokenFile := filepath.Join(t.TempDir(), "token")
	encode := base64.RawURLEncoding.EncodeToString
	token := encode([]byte(`{"alg":"RS256"}`)) + "." + encode([]byte(`{"kubernetes.io":{"serviceaccount":{"name":"x","uid":"1234"}}}`)) + "." + encode([]byte("sig"))
	if err := os.WriteFile(tokenFile, []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	resolve := func(cfg runtimeConfig) string {
		t.Helper()
		id, err := resolveInstanceID(cfg, tokenFile)
		if err != nil {
			t.Fatalf("resolveInstanceID() error = %v", err)
		}
		return id
	}

	base := resolve(runtimeConfig{syncMode: modePull})
	if len(base) != 16 || base != resolve(runtimeConfig{syncMode: modePull}) {
		t.Fatalf("instance ID %q is not a stable 16 character value", base)
	}
	if base == resolve(runtimeConfig{syncMode: modePull, hostAPIServer: "https://other"}) {
		t.Error("instance ID does not depend on the source cluster")
	}
	if base == resolve(runtimeConfig{syncMode: modePull, instanceID: "explicit"}) {
		t.Error("INSTANCE_ID is ignored")
	}
	if _, err := resolveInstanceID(runtimeConfig{}, tokenFile+".missing"); err == nil {
		t.Error("resolveInstanceID() expected error without a token")
	}
}

func TestWarningLimiter(t *testing.T) {
	var limiter warningLimiter
	now := time.Now()
	steps := []struct {
		name, warning string
		at            time.Time
		want          bool
	}{
		{"first", "conflict", now, true},
		{"repeat", "conflict", now.Add(time.Minute), false},
		{"different", "missing", now.Add(time.Minute), true},
		{"after interval", "conflict", now.Add(warningRepeatInterval), true},
	}
	for _, step := range steps {
		if got := limiter.allow("ns/s", step.warning, step.at); got != step.want {
			t.Errorf("%s: allow() = %v, want %v", step.name, got, step.want)
		}
	}
	limiter.reset("ns/s")
	if !limiter.allow("ns/s", "conflict", now.Add(warningRepeatInterval)) {
		t.Error("allow() after reset = false, want true")
	}
}

func startPush(t *testing.T, c *controller) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); c.runPush(ctx) }()
	return func() { cancel(); <-done }
}

func deleteSource(t *testing.T, local, _ *fake.Clientset, src *corev1.Secret) {
	t.Helper()
	if err := local.CoreV1().Secrets(src.Namespace).Delete(context.Background(), src.Name, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
}

func updateSecret(t *testing.T, client *fake.Clientset, secret *corev1.Secret) {
	t.Helper()
	if _, err := client.CoreV1().Secrets(secret.Namespace).Update(context.Background(), secret, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
}

func getSecret(t *testing.T, client *fake.Clientset, namespace, name string) *corev1.Secret {
	t.Helper()
	secret, err := client.CoreV1().Secrets(namespace).Get(context.Background(), name, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return secret
}
