package main

import (
	"context"
	"crypto/sha256"
	"log"
	"os"
	"time"
)

const credentialCheckInterval = time.Minute

// fileWatch detects changes to credential files that clients read only once.
type fileWatch struct {
	hashes map[string][sha256.Size]byte
}

// credentialFiles lists the files whose rotation needs new clients. Bearer token
// files are absent because they are re-read while running.
func credentialFiles(cfg runtimeConfig) []string {
	files := []string{cfg.hostKubeconfig, cfg.bridgeCAFile}
	if cfg.hostKubeconfig == "" && cfg.hostAPIServer != "" {
		files = append(files, cfg.hostCAFile)
	}
	return files
}

// newFileWatch records the current content. Call it before building the clients.
func newFileWatch(files []string) *fileWatch {
	w := &fileWatch{hashes: map[string][sha256.Size]byte{}}
	for _, file := range files {
		if file == "" {
			continue
		}
		if raw, err := os.ReadFile(file); err == nil {
			w.hashes[file] = sha256.Sum256(raw)
		}
	}
	return w
}

// changed returns a file whose content differs, or "". Unreadable and empty files
// are ignored, since a file may be missing briefly while it is replaced.
func (w *fileWatch) changed() string {
	for file, hash := range w.hashes {
		raw, err := os.ReadFile(file)
		if err == nil && len(raw) > 0 && sha256.Sum256(raw) != hash {
			return file
		}
	}
	return ""
}

// run calls onChange once when a file changes.
func (w *fileWatch) run(ctx context.Context, interval time.Duration, onChange func()) {
	if len(w.hashes) == 0 {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if file := w.changed(); file != "" {
				log.Printf("%s changed; exiting so the restarted controller uses it", file)
				onChange()
				return
			}
		}
	}
}
