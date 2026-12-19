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
	"strings"

	"k8s.io/client-go/util/certificate"
	"k8s.io/klog/v2"
)

// cleaningFileStore wraps certificate.FileStore and removes unreferenced
// timestamped PEM files after each successful Update. client-go's FileStore
// writes a new multus-client-<timestamp>.pem on every rotation but never
// deletes the previous ones, which can fill the node filesystem over time.
type cleaningFileStore struct {
	certificate.FileStore
	certDir string
	prefix  string
}

func (s *cleaningFileStore) Update(certData, keyData []byte) (*tls.Certificate, error) {
	cert, err := s.FileStore.Update(certData, keyData)
	if err != nil {
		return nil, fmt.Errorf("failed to update certificate store: %w", err)
	}
	if cleanErr := cleanupStaleCertFiles(s.certDir, s.prefix); cleanErr != nil {
		klog.ErrorS(cleanErr, "failed to cleanup stale cert files", "certDir", s.certDir)
	}
	return cert, nil
}

// cleanupStaleCertFiles deletes timestamped cert PEMs in certDir that are not
// referenced by the current (or in-progress updated) symlink. Symlink files
// themselves are never removed.
func cleanupStaleCertFiles(certDir, pairNamePrefix string) error {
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

	if target, ok := resolveSymlinkTarget(currentPath); ok {
		keep[target] = struct{}{}
	}
	if target, ok := resolveSymlinkTarget(updatedPath); ok {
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

func resolveSymlinkTarget(path string) (string, bool) {
	fi, err := os.Lstat(path)
	if err != nil {
		return "", false
	}
	if fi.Mode()&os.ModeSymlink == 0 {
		return "", false
	}
	target, err := os.Readlink(path)
	if err != nil {
		return "", false
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(filepath.Dir(path), target)
	}
	return filepath.Clean(target), true
}
