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

package standard_test

import (
	"context"
	"testing"

	"github.com/attestantio/vouch/services/executionconfig/standard"
	"github.com/attestantio/vouch/testing/logger"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

const (
	minValueWarning = "Execution configuration min_value is ignored for Gloas proposals; set epbs_builder_config.min_bid instead"
	withMinValue    = `{"version":2,"min_value":"0.1"}`
	withoutMinValue = `{"version":2}`
)

// warnings returns the number of warnings that name an instance in the captured log.
func warnings(capture *logger.LogCapture, name string) int {
	count := 0
	for _, entry := range capture.Entries() {
		if entry["message"] == minValueWarning && entry["level"] == "warn" && entry["name"] == name {
			count++
		}
	}

	return count
}

func TestMinValueWarningOncePerChange(t *testing.T) {
	ctx := context.Background()
	capture := logger.NewLogCapture()
	majordomoSvc := newRecordingMajordomo()
	majordomoSvc.respond(configURL, withMinValue)
	recorder := &recordingScheduler{}
	params := newGoodParams()
	params.logLevel = zerolog.TraceLevel
	params.name = "builderconfig"
	params.majordomo = majordomoSvc
	params.scheduler = recorder
	params.configURL = configURL
	_, err := standard.New(ctx, append(params.options(), standard.WithMinValueWarning(true))...)
	require.NoError(t, err)
	refresh := recorder.job(t, "Fetch builderconfig execution configuration").job

	// New loads the configuration once; refetching the same configuration does not warn again.
	refresh(ctx)
	refresh(ctx)
	require.Equal(t, 1, warnings(capture, "builderconfig"))

	// Clearing the condition and then restoring it warns again.
	majordomoSvc.respond(configURL, withoutMinValue)
	refresh(ctx)
	require.Equal(t, 1, warnings(capture, "builderconfig"))
	majordomoSvc.respond(configURL, withMinValue)
	refresh(ctx)
	require.Equal(t, 2, warnings(capture, "builderconfig"))
}

// TestMinValueWarningOnlyWhenEnabled shows that of two instances that load the same configuration, only the
// one that asks to warn does so.  The block relay still uses min_value, so it has nothing to warn about.
func TestMinValueWarningOnlyWhenEnabled(t *testing.T) {
	ctx := context.Background()
	capture := logger.NewLogCapture()
	recorder := &recordingScheduler{}
	for name, warn := range map[string]bool{"blockrelay": false, "builderconfig": true} {
		majordomoSvc := newRecordingMajordomo()
		majordomoSvc.respond(configURL, withMinValue)
		params := newGoodParams()
		params.logLevel = zerolog.TraceLevel
		params.name = name
		params.majordomo = majordomoSvc
		params.scheduler = recorder
		params.configURL = configURL
		_, err := standard.New(ctx, append(params.options(), standard.WithMinValueWarning(warn))...)
		require.NoError(t, err)
	}

	require.Equal(t, 1, warnings(capture, "builderconfig"))
	require.Equal(t, 0, warnings(capture, "blockrelay"))
}
