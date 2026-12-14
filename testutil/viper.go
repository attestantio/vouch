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
	"regexp"
	"strings"
	"testing"

	"github.com/spf13/viper"
)

// notEnvironmentName matches what cannot be part of the name of an environment variable.
var notEnvironmentName = regexp.MustCompile(`[^A-Z0-9]+`)

// IsolateViper resets viper for the test, and again when the test ends.  It gives viper an environment prefix that is
// the test's own, so that neither the environment of the machine nor that of another test reaches the test.
// The prefix is TEST_ and the name of the test in capitals, with an underscore for anything that is not a letter or a
// digit, so that TestExample/Case has the prefix TEST_TESTEXAMPLE_CASE.
func IsolateViper(t *testing.T) {
	t.Helper()

	viper.Reset()
	t.Cleanup(viper.Reset)
	viper.SetEnvPrefix("TEST_" + notEnvironmentName.ReplaceAllString(strings.ToUpper(t.Name()), "_"))
	viper.SetEnvKeyReplacer(strings.NewReplacer("-", "_", ".", "_"))
	viper.AutomaticEnv()
}
