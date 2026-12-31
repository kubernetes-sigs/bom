/*
Copyright 2026 The Kubernetes Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package golden

import (
	"crypto/sha1" //nolint:gosec // SPDX file checksums and verification codes are SHA1
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"sigs.k8s.io/bom/pkg/serialize"
	"sigs.k8s.io/bom/pkg/spdx"
)

// TestGenerateCollidingFileIDs generates a document from a directory
// holding files whose identifiers collide once sanitized (a path
// separator and a dash both become a dash, a literal "C32" reads like an
// encoded space) and checks that every file is related to the package,
// that the package verification code covers all of them, and that the
// document passes the validation of the files it was generated from.
func TestGenerateCollidingFileIDs(t *testing.T) {
	for name, files := range map[string][]string{
		"separator and dash": {"d/x.txt", "d-x.txt"},
		"encoded space":      {"a b.txt", "aC32b.txt"},
		"alongside others":   {"README", "d/x.txt", "d-x.txt", "e/f.txt"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "proj")
			sums := make([]string, 0, len(files))
			for _, file := range files {
				path := filepath.Join(dir, filepath.FromSlash(file))
				content := []byte("content of " + file + "\n")
				require.NoError(t, os.MkdirAll(filepath.Dir(path), os.FileMode(0o755)))
				require.NoError(t, os.WriteFile(path, content, os.FileMode(0o644)))
				sum := sha1.Sum(content) //nolint:gosec // SPDX file checksum
				sums = append(sums, hex.EncodeToString(sum[:]))
			}
			// The verification code is the SHA1 of the sorted file
			// SHA1s, joined: computed here without bom.
			slices.Sort(sums)
			code := sha1.Sum([]byte(strings.Join(sums, ""))) //nolint:gosec // SPDX verification code

			doc, err := spdx.NewDocBuilder().Generate(&spdx.DocGenerateOptions{
				Directories:        []string{dir},
				Name:               "probe",
				Namespace:          "https://example.com/ns",
				LicenseListVersion: "v3.28.0",
			})
			require.NoError(t, err)

			out, err := (&serialize.JSON{}).Serialize(doc)
			require.NoError(t, err)
			var parsed struct {
				Files []struct {
					ID       string `json:"SPDXID"`
					FileName string `json:"fileName"`
				} `json:"files"`
				Packages []struct {
					ID           string   `json:"SPDXID"`
					Name         string   `json:"name"`
					HasFiles     []string `json:"hasFiles"`
					Verification struct {
						Value string `json:"packageVerificationCodeValue"`
					} `json:"packageVerificationCode"`
				} `json:"packages"`
				Relationships []struct {
					Element string `json:"spdxElementId"`
					Type    string `json:"relationshipType"`
					Related string `json:"relatedSpdxElement"`
				} `json:"relationships"`
			}
			require.NoError(t, json.Unmarshal([]byte(out), &parsed))

			// Every file has an identifier of its own...
			require.Len(t, parsed.Files, len(files))
			fileIDs := make([]string, 0, len(parsed.Files))
			names := make([]string, 0, len(parsed.Files))
			for _, f := range parsed.Files {
				require.NotContains(t, fileIDs, f.ID, "identifier %s is not unique", f.ID)
				fileIDs = append(fileIDs, f.ID)
				names = append(names, f.FileName)
			}
			require.ElementsMatch(t, files, names)

			// ...and the package contains all of them, and says so.
			require.Len(t, parsed.Packages, 1)
			pkg := parsed.Packages[0]
			require.ElementsMatch(t, fileIDs, pkg.HasFiles)
			contained := []string{}
			for _, rel := range parsed.Relationships {
				if rel.Element == pkg.ID && rel.Type == "CONTAINS" {
					contained = append(contained, rel.Related)
				}
			}
			require.ElementsMatch(t, fileIDs, contained)
			require.Equal(t, hex.EncodeToString(code[:]), pkg.Verification.Value)

			// The files the document was generated from validate
			// against it.
			t.Chdir(dir)
			results, err := doc.ValidateFiles(files)
			require.NoError(t, err)
			require.Len(t, results, len(files))
			for _, res := range results {
				require.True(t, res.Success, "%s: %s", res.FileName, res.Message)
			}
		})
	}
}
