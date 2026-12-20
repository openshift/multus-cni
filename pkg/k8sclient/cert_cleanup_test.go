// Copyright (c) 2026 Multus Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package k8sclient

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCleanupStaleCertFiles(t *testing.T) {
	certDir := t.TempDir()
	prefix := "multus-client"

	currentTarget := filepath.Join(certDir, "multus-client-2026-03-19-12-00-00.pem")
	staleOlder := filepath.Join(certDir, "multus-client-2024-10-08-01-00-00.pem")
	staleNewer := filepath.Join(certDir, "multus-client-2026-03-18-12-00-00.pem")
	unrelated := filepath.Join(certDir, "other-file.pem")
	nonTimestamp := filepath.Join(certDir, "multus-client-backup.pem")
	currentLink := filepath.Join(certDir, "multus-client-current.pem")

	for _, path := range []string{currentTarget, staleOlder, staleNewer, unrelated, nonTimestamp} {
		if err := os.WriteFile(path, []byte("dummy"), 0600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
	if err := os.Symlink(currentTarget, currentLink); err != nil {
		t.Fatalf("symlink current: %v", err)
	}

	if err := cleanupStaleCertFiles(certDir, prefix); err != nil {
		t.Fatalf("cleanupStaleCertFiles: %v", err)
	}

	assertExists(t, currentTarget)
	assertExists(t, currentLink)
	assertExists(t, unrelated)
	assertExists(t, nonTimestamp)
	assertMissing(t, staleOlder)
	assertMissing(t, staleNewer)
}

func TestCleanupStaleCertFilesKeepsUpdatedTarget(t *testing.T) {
	certDir := t.TempDir()
	prefix := "multus-client"

	currentTarget := filepath.Join(certDir, "multus-client-2026-03-19-12-00-00.pem")
	updatedTarget := filepath.Join(certDir, "multus-client-2026-03-19-12-05-00.pem")
	stale := filepath.Join(certDir, "multus-client-2026-03-18-12-00-00.pem")
	currentLink := filepath.Join(certDir, "multus-client-current.pem")
	updatedLink := filepath.Join(certDir, "multus-client-updated.pem")

	for _, path := range []string{currentTarget, updatedTarget, stale} {
		if err := os.WriteFile(path, []byte("dummy"), 0600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
	if err := os.Symlink(currentTarget, currentLink); err != nil {
		t.Fatalf("symlink current: %v", err)
	}
	if err := os.Symlink(updatedTarget, updatedLink); err != nil {
		t.Fatalf("symlink updated: %v", err)
	}

	if err := cleanupStaleCertFiles(certDir, prefix); err != nil {
		t.Fatalf("cleanupStaleCertFiles: %v", err)
	}

	assertExists(t, currentTarget)
	assertExists(t, updatedTarget)
	assertExists(t, currentLink)
	assertExists(t, updatedLink)
	assertMissing(t, stale)
}

func TestCleanupStaleCertFilesRelativeDirAbsoluteSymlink(t *testing.T) {
	// client-go FileStore Abs()'s symlink targets; cleanup must Abs(certDir) too
	// or the keep-set compare fails and the live PEM is deleted.
	parent := t.TempDir()
	certDirName := "certs"
	certDir := filepath.Join(parent, certDirName)
	if err := os.Mkdir(certDir, 0755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	currentTarget := filepath.Join(certDir, "multus-client-2026-03-19-12-00-00.pem")
	stale := filepath.Join(certDir, "multus-client-2026-03-18-12-00-00.pem")
	currentLink := filepath.Join(certDir, "multus-client-current.pem")

	for _, path := range []string{currentTarget, stale} {
		if err := os.WriteFile(path, []byte("dummy"), 0600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
	absTarget, err := filepath.Abs(currentTarget)
	if err != nil {
		t.Fatalf("abs target: %v", err)
	}
	if err := os.Symlink(absTarget, currentLink); err != nil {
		t.Fatalf("symlink current: %v", err)
	}

	cwd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	defer func() {
		if err := os.Chdir(cwd); err != nil {
			t.Errorf("restore working directory to %s: %v", cwd, err)
		}
	}()
	if err := os.Chdir(parent); err != nil {
		t.Fatalf("chdir: %v", err)
	}

	if err := cleanupStaleCertFiles(certDirName, "multus-client"); err != nil {
		t.Fatalf("cleanupStaleCertFiles: %v", err)
	}

	assertExists(t, currentTarget)
	assertExists(t, currentLink)
	assertMissing(t, stale)
}

func TestCleanupStaleCertFilesMissingDir(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	if err := cleanupStaleCertFiles(missing, "multus-client"); err != nil {
		t.Fatalf("expected nil for missing dir, got %v", err)
	}
}

func assertExists(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); err != nil {
		t.Fatalf("expected %s to exist: %v", path, err)
	}
}

func assertMissing(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("expected %s to be removed, Lstat err=%v", path, err)
	}
}
