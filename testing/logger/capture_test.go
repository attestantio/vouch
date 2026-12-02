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

package logger

import (
	"encoding/json"
	"fmt"
	"math"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestHasLog(t *testing.T) {
	tests := []struct {
		name   string
		fields map[string]any
		match  bool
	}{
		{
			name: "MatchingTypedFields",
			fields: map[string]any{
				"active": true,
				"count":  uint64(2),
				"name":   "vouch",
				"ratio":  0.5,
			},
			match: true,
		},
		{
			name:   "MismatchedFloat",
			fields: map[string]any{"ratio": 0.25},
		},
		{
			// A string parses to no number, which must not match zero.
			name:   "FloatAgainstString",
			fields: map[string]any{"name": 0.0},
		},
		{
			name: "MismatchedField",
			fields: map[string]any{
				"count": uint64(3),
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			capture := &LogCapture{
				entries: []map[string]any{{
					"active": true,
					"count":  json.Number("2"),
					"name":   "vouch",
					"ratio":  json.Number("0.5"),
				}},
			}

			require.Equal(t, test.match, capture.HasLog(test.fields))
		})
	}
}

// TestHasLogMaxUint64 matches a uint64 too large for float64, such as the self-build builder
// index.  Converting such a float back to uint64 gives a different value on amd64 and arm64.
func TestHasLogMaxUint64(t *testing.T) {
	capture := &LogCapture{entries: make([]map[string]any, 0)}
	_, err := fmt.Fprintf(capture, `{"value":%d}`, uint64(math.MaxUint64))
	require.NoError(t, err)

	require.True(t, capture.HasLog(map[string]any{"value": uint64(math.MaxUint64)}))
}

func TestWriteRejectsTrailingData(t *testing.T) {
	capture := &LogCapture{}
	_, err := capture.Write([]byte(`{"message":"first"}{"message":"second"}`))
	require.Error(t, err)
	require.Empty(t, capture.Entries())
}

// TestHasLogLargeIntegersExact tells apart integers that round to the same float64.
func TestHasLogLargeIntegersExact(t *testing.T) {
	capture := &LogCapture{}
	_, err := fmt.Fprintf(capture, `{"unsigned":%d,"signed":%d}`, uint64(math.MaxUint64-1), int64(1<<53+1))
	require.NoError(t, err)

	require.False(t, capture.HasLog(map[string]any{"unsigned": uint64(math.MaxUint64)}))
	require.True(t, capture.HasLog(map[string]any{"unsigned": uint64(math.MaxUint64 - 1)}))
	require.False(t, capture.HasLog(map[string]any{"signed": int64(1 << 53)}))
	require.True(t, capture.HasLog(map[string]any{"signed": int64(1<<53 + 1)}))
}

// TestEntriesDuringConcurrentWrite reads Entries while another goroutine is still capturing
// output, which is how the multinode submitters log once their submission has already returned.
// The final length assertion also proves every write was captured, so the writes need no
// assertion of their own on the writing goroutine.
func TestEntriesDuringConcurrentWrite(t *testing.T) {
	capture := &LogCapture{
		entries: make([]map[string]any, 0),
	}

	var wg sync.WaitGroup
	wg.Go(func() {
		for i := range 128 {
			_, _ = fmt.Fprintf(capture, `{"message":"entry","index":%d}`, i)
		}
	})

	for range 128 {
		for _, entry := range capture.Entries() {
			require.Equal(t, "entry", entry["message"])
		}
	}
	wg.Wait()

	require.Len(t, capture.Entries(), 128)
}
