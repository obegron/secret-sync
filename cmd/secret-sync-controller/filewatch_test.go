package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFileWatchReportsRotation(t *testing.T) {
	file := filepath.Join(t.TempDir(), "config")
	write := func(content string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("old")
	w := newFileWatch(credentialFiles(runtimeConfig{hostKubeconfig: file}))
	if got := w.changed(); got != "" {
		t.Fatalf("changed() = %q before a change", got)
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if got := w.changed(); got != "" {
		t.Fatalf("changed() = %q for a missing file", got)
	}

	write("new")
	called := make(chan struct{})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go w.run(ctx, time.Millisecond, func() { close(called) })
	select {
	case <-called:
	case <-ctx.Done():
		t.Fatal("run() did not report the change")
	}
}
