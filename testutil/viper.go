// Copyright © 2026 Attestant Limited.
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

package testutil

import (
	"crypto/sha256"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/spf13/viper"
)

// notEnvironmentName matches what cannot be part of the name of an environment variable.
var notEnvironmentName = regexp.MustCompile(`[^A-Z0-9]+`)

// IsolateViper resets viper for the test, and again when the test ends.  It gives viper an environment prefix that is
// the test's own, so that neither the environment of the machine nor that of another test reaches the test, and returns
// the prefix.
// The prefix is TEST_, the name of the test in capitals with an underscore for anything that is not a letter or a
// digit, and a hash of the name.  The name alone would give TestExample/Case-A and TestExample/Case_A the same prefix;
// the hash, of the name as it is, tells them apart.
func IsolateViper(t *testing.T) string {
	t.Helper()

	name := t.Name()
	hash := sha256.Sum256([]byte(name))
	prefix := fmt.Sprintf("TEST_%s_%X", notEnvironmentName.ReplaceAllString(strings.ToUpper(name), "_"), hash[:8])
	viper.Reset()
	t.Cleanup(viper.Reset)
	viper.SetEnvPrefix(prefix)
	viper.SetEnvKeyReplacer(strings.NewReplacer("-", "_", ".", "_"))
	viper.AutomaticEnv()

	return prefix
}
