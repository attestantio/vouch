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

package testutil_test

import (
	"testing"

	"github.com/attestantio/vouch/testutil"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestIsolateViper(t *testing.T) {
	t.Run("ResetsViper", func(t *testing.T) {
		viper.Set("left.over", "value")
		t.Cleanup(viper.Reset)

		testutil.IsolateViper(t)

		require.False(t, viper.IsSet("left.over"))
	})

	t.Run("ResetsViperAtTheEnd", func(t *testing.T) {
		t.Run("Inner", func(t *testing.T) {
			testutil.IsolateViper(t)
			viper.Set("set.by.test", "value")
		})

		require.False(t, viper.IsSet("set.by.test"))
	})

	t.Run("ReadsOnlyTheEnvironmentOfTheTest", func(t *testing.T) {
		testutil.IsolateViper(t)
		// The prefix of this test is TEST_ and its name, in capitals and with underscores.
		t.Setenv("TEST_TESTISOLATEVIPER_READSONLYTHEENVIRONMENTOFTHETEST_SOME_KEY", "from the test")
		t.Setenv("TEST_TESTISOLATEVIPER_ANOTHERTEST_OTHER_KEY", "from another test")
		t.Setenv("VOUCH_OTHER_KEY", "from Vouch")

		require.Equal(t, "from the test", viper.GetString("some.key"))
		require.Equal(t, "from the test", viper.GetString("some-key"))
		require.Empty(t, viper.GetString("other.key"))
	})
}
