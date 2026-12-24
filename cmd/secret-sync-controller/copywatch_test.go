package main

import (
	"context"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func TestDeletedAndEditedCopiesAreRestored(t *testing.T) {
	ctx := context.Background()
	local, host := fake.NewSimpleClientset(), fake.NewSimpleClientset()
	src := sourceSecret(`[{"kind":"cluster","namespace":"a"}]`)
	if _, err := local.CoreV1().Secrets(src.Namespace).Create(ctx, src, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	ctrl := pushController(host, local) // resync is off, so only the watch can help
	ctrl.instanceID = "mine"
	defer startPush(t, ctrl)()
	eventually(t, "initial copy", func() bool { return secretExists(t, host, "a", src.Name) })
	time.Sleep(50 * time.Millisecond) // let the watch start

	if err := host.CoreV1().Secrets("a").Delete(ctx, src.Name, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "deleted copy to return", func() bool { return secretExists(t, host, "a", src.Name) })

	edited := getSecret(t, host, "a", src.Name)
	edited.Data = map[string][]byte{"key": []byte("tampered")}
	updateSecret(t, host, edited)
	eventually(t, "edited copy to be repaired", func() bool {
		return string(getSecret(t, host, "a", src.Name).Data["key"]) == "value"
	})

	// Our own writes must not trigger more work.
	time.Sleep(50 * time.Millisecond)
	before := ctrl.metrics.reconcileTotal.Load()
	time.Sleep(100 * time.Millisecond)
	if after := ctrl.metrics.reconcileTotal.Load(); after != before {
		t.Fatalf("reconcileTotal still grows: %d -> %d", before, after)
	}
}

func TestSlimCopyDropsDataAndDetectsDrift(t *testing.T) {
	secret := sourceSecret("")
	checksum, err := secretChecksum(secret)
	if err != nil {
		t.Fatal(err)
	}
	secret.Annotations = map[string]string{annChecksum: checksum, annSourceRef: "ns/src"}
	for _, drifted := range []bool{false, true} {
		if drifted {
			secret.Data["key"] = []byte("tampered")
		}
		obj, err := slimCopy(secret)
		if err != nil {
			t.Fatal(err)
		}
		// Informers may transform an object more than once.
		if obj, err = slimCopy(obj); err != nil {
			t.Fatal(err)
		}
		slim := obj.(*corev1.Secret)
		if slim.Data != nil || slim.Annotations[annSourceRef] != "ns/src" {
			t.Fatalf("slimCopy() = %+v", slim)
		}
		if got := slim.Annotations[annDrifted] != ""; got != drifted {
			t.Fatalf("drifted = %v, want %v", got, drifted)
		}
	}
}
