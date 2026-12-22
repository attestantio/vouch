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

package logger_test

import (
	"fmt"
	"math"
	"testing"

	"github.com/attestantio/vouch/testing/logger"
	"github.com/stretchr/testify/require"
)

// TestHasLogMaxUint64 matches a uint64 too large for float64, such as the self-build builder
// index.  Converting such a float back to uint64 gives a different value on amd64 and arm64.
func TestHasLogMaxUint64(t *testing.T) {
	capture := &logger.LogCapture{}
	_, err := fmt.Fprintf(capture, `{"value":%d}`, uint64(math.MaxUint64))
	require.NoError(t, err)

	require.True(t, capture.HasLog(map[string]any{"value": uint64(math.MaxUint64)}))
}

// TestHasLogLargeIntegersExact tells apart integers that round to the same float64.
func TestHasLogLargeIntegersExact(t *testing.T) {
	capture := &logger.LogCapture{}
	_, err := fmt.Fprintf(capture, `{"unsigned":%d,"signed":%d}`, uint64(math.MaxUint64-1), int64(1<<53+1))
	require.NoError(t, err)

	require.False(t, capture.HasLog(map[string]any{"unsigned": uint64(math.MaxUint64)}))
	require.True(t, capture.HasLog(map[string]any{"unsigned": uint64(math.MaxUint64 - 1)}))
	require.False(t, capture.HasLog(map[string]any{"signed": int64(1 << 53)}))
	require.True(t, capture.HasLog(map[string]any{"signed": int64(1<<53 + 1)}))
}

func TestWrite(t *testing.T) {
	tests := []struct {
		name  string
		input string
		err   string
	}{
		{name: "Entry", input: "{\"message\":\"ok\"}\n"},
		{name: "Truncated", input: `{"message":`, err: "unexpected EOF"},
		{name: "SecondEntry", input: `{"message":"ok"}{"message":"second"}`, err: "trailing data after log entry"},
		{name: "StrayBrace", input: `{"message":"ok"}}`, err: "trailing data after log entry"},
		{name: "StrayBracket", input: `{"message":"ok"}]`, err: "trailing data after log entry"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			capture := &logger.LogCapture{}
			n, err := capture.Write([]byte(test.input))
			if test.err != "" {
				require.EqualError(t, err, test.err)
				require.Zero(t, n)
				require.Empty(t, capture.Entries())

				return
			}
			require.NoError(t, err)
			require.Equal(t, len(test.input), n)
			require.True(t, capture.HasLog(map[string]any{"message": "ok"}))
		})
	}
}
