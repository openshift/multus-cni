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
	"crypto/tls"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"k8s.io/client-go/util/certificate"
	"k8s.io/klog/v2"
)

// client-go FileStore names rotated pairs with time.Now().Format("2006-01-02-15-04-05").
var certTimestampRE = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}-\d{2}-\d{2}-\d{2}$`)

// cleaningFileStore wraps certificate.FileStore and removes unreferenced
// timestamped PEM files after each successful Update. client-go's FileStore
// writes a new multus-client-<timestamp>.pem on every rotation but never
// deletes the previous ones, which can fill the node filesystem over time.
type cleaningFileStore struct {
	certificate.FileStore
	certDir string
	prefix  string
	mu      sync.Mutex
}

func (s *cleaningFileStore) Update(certData, keyData []byte) (*tls.Certificate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	cert, err := s.FileStore.Update(certData, keyData)
	if err != nil {
		return nil, fmt.Errorf("failed to update certificate store: %w", err)
	}
	if cleanErr := cleanupStaleCertFiles(s.certDir, s.prefix); cleanErr != nil {
		klog.ErrorS(cleanErr, "failed to cleanup stale cert files", "certDir", s.certDir)
	}
	return cert, nil
}

// cleanupLocked removes unreferenced PEMs while holding the store mutex so
// startup cleanup cannot race an in-flight rotation Update.
func (s *cleaningFileStore) cleanupLocked() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cleanErr := cleanupStaleCertFiles(s.certDir, s.prefix); cleanErr != nil {
		klog.ErrorS(cleanErr, "failed to cleanup stale cert files", "certDir", s.certDir)
	}
}

// cleanupStaleCertFiles deletes timestamped cert PEMs in certDir that are not
// referenced by the current (or in-progress updated) symlink. Symlink files
// themselves are never removed.
func cleanupStaleCertFiles(certDir, pairNamePrefix string) error {
	absCertDir, err := filepath.Abs(certDir)
	if err != nil {
		return fmt.Errorf("failed to resolve certificate directory %s: %w", certDir, err)
	}
	certDir = absCertDir

	entries, err := os.ReadDir(certDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("failed to list certificate directory %s: %w", certDir, err)
	}

	keep := map[string]struct{}{}
	currentPath := filepath.Join(certDir, pairNamePrefix+"-current.pem")
	updatedPath := filepath.Join(certDir, pairNamePrefix+"-updated.pem")
	keep[filepath.Clean(currentPath)] = struct{}{}
	keep[filepath.Clean(updatedPath)] = struct{}{}

	if target, ok, err := resolveSymlinkTarget(currentPath); err != nil {
		return fmt.Errorf("failed to inspect current certificate symlink %s: %w", currentPath, err)
	} else if ok {
		keep[target] = struct{}{}
	}
	if target, ok, err := resolveSymlinkTarget(updatedPath); err != nil {
		return fmt.Errorf("failed to inspect updated certificate symlink %s: %w", updatedPath, err)
	} else if ok {
		keep[target] = struct{}{}
	}

	prefix := pairNamePrefix + "-"
	const suffix = ".pem"
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, suffix) {
			continue
		}
		qualifier := strings.TrimSuffix(strings.TrimPrefix(name, prefix), suffix)
		if qualifier == "current" || qualifier == "updated" {
			continue
		}
		// Only remove pairs named like client-go FileStore timestamped PEMs.
		if !certTimestampRE.MatchString(qualifier) {
			continue
		}

		fullPath := filepath.Clean(filepath.Join(certDir, name))
		if _, ok := keep[fullPath]; ok {
			continue
		}
		if err := os.Remove(fullPath); err != nil && !os.IsNotExist(err) {
			klog.ErrorS(err, "failed to remove stale cert file", "path", fullPath)
			continue
		}
		klog.V(4).InfoS("removed stale cert file", "path", fullPath)
	}
	return nil
}

func resolveSymlinkTarget(path string) (string, bool, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "", false, nil
		}
		return "", false, err
	}
	if fi.Mode()&os.ModeSymlink == 0 {
		return "", false, nil
	}
	target, err := os.Readlink(path)
	if err != nil {
		return "", false, err
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(filepath.Dir(path), target)
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return "", false, err
	}
	return filepath.Clean(absTarget), true, nil
}
