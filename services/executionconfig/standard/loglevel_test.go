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
	"errors"
	"testing"

	"github.com/attestantio/vouch/services/executionconfig/standard"
	"github.com/attestantio/vouch/testing/logger"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

// TestLogLevel shows that the service logs at the level that it is given, whatever the level of the process.
func TestLogLevel(t *testing.T) {
	tests := []struct {
		name  string
		level zerolog.Level
		// error is true if the error that a failed fetch logs is expected in the log.
		error bool
		// trace is true if the trace messages of a fetch are expected in the log.
		trace bool
	}{
		{name: "Disabled", level: zerolog.Disabled},
		{name: "Error", level: zerolog.ErrorLevel, error: true},
		{name: "Trace", level: zerolog.TraceLevel, error: true, trace: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			// The capture sets the level of the process to trace.
			capture := logger.NewLogCapture()
			majordomoSvc := newRecordingMajordomo()
			majordomoSvc.fail(configURL, errors.New("source unavailable"))
			params := newGoodParams()
			params.logLevel = test.level
			params.majordomo = majordomoSvc
			params.configURL = configURL
			_, err := standard.New(context.Background(), params.options()...)
			require.NoError(t, err)

			require.Equal(t, test.error, capture.HasLog(map[string]any{"message": "Failed to obtain execution configuration"}))
			require.Equal(t, test.trace, capture.HasLog(map[string]any{"message": "Obtained configuration"}))
		})
	}
}
