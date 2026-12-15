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
	"testing/synctest"
	"time"

	"github.com/attestantio/vouch/services/executionconfig/standard"
	"github.com/attestantio/vouch/testing/logger"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

const fetchTimeout = 5 * time.Second

// TestFirstFetchTimeout shows that a first fetch that outlasts the timeout ends at it, and that the service then
// resolves from its fallbacks.  Each test runs in a synctest bubble, whose clock moves when everything waits, so
// that the time that the fetch took is exact.
func TestFirstFetchTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		capture := logger.NewLogCapture()
		majordomoSvc := newRecordingMajordomo()
		majordomoSvc.hang(configURL)
		params := newGoodParams()
		params.logLevel = zerolog.TraceLevel
		params.majordomo = majordomoSvc
		params.configURL = configURL
		params.timeout = fetchTimeout

		started := time.Now()
		s, err := standard.New(context.Background(), params.options()...)
		require.NoError(t, err)

		require.Equal(t, fetchTimeout, time.Since(started), "time taken by the first fetch")
		require.Equal(t, 1, majordomoSvc.requests(configURL))
		require.Equal(t, byte(0x01), feeRecipientByte(t, s))
		require.True(t, capture.HasLog(map[string]any{
			"message": "Failed to obtain execution configuration",
			"level":   "error",
			"error":   "failed to obtain execution configuration: context deadline exceeded",
		}), "%v", capture.Entries())
	})
}

// TestRefreshTimeout shows that a refresh that outlasts the timeout ends at it, and that the configuration fetched
// before stays in use.
func TestRefreshTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		majordomoSvc := newRecordingMajordomo()
		majordomoSvc.respond(configURL, feeRecipient1)
		recorder := &recordingScheduler{}
		params := newGoodParams()
		params.majordomo = majordomoSvc
		params.scheduler = recorder
		params.configURL = configURL
		params.timeout = fetchTimeout
		s, err := standard.New(ctx, params.options()...)
		require.NoError(t, err)
		require.Equal(t, byte(0x11), feeRecipientByte(t, s))

		majordomoSvc.hang(configURL)
		started := time.Now()
		recorder.job(t, "Fetch relay execution configuration").job(ctx)

		require.Equal(t, fetchTimeout, time.Since(started), "time taken by the refresh")
		require.Equal(t, 2, majordomoSvc.requests(configURL))
		require.Equal(t, byte(0x11), feeRecipientByte(t, s))

		// The next refresh is bounded afresh, and takes the configuration once the server answers.
		majordomoSvc.respond(configURL, feeRecipient2)
		recorder.job(t, "Fetch relay execution configuration").job(ctx)
		require.Equal(t, byte(0x22), feeRecipientByte(t, s))
	})
}

// TestRefreshFailureAfterTimeout shows that a refresh whose source fails with an error ends at once with that
// error, whatever the source did for the refresh before, and that the configuration fetched before stays in use.
func TestRefreshFailureAfterTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		capture := logger.NewLogCapture()
		majordomoSvc := newRecordingMajordomo()
		majordomoSvc.respond(configURL, feeRecipient1)
		recorder := &recordingScheduler{}
		params := newGoodParams()
		params.logLevel = zerolog.TraceLevel
		params.majordomo = majordomoSvc
		params.scheduler = recorder
		params.configURL = configURL
		params.timeout = fetchTimeout
		s, err := standard.New(ctx, params.options()...)
		require.NoError(t, err)
		refresh := recorder.job(t, "Fetch relay execution configuration").job

		majordomoSvc.hang(configURL)
		refresh(ctx)

		majordomoSvc.fail(configURL, errors.New("source unavailable"))
		started := time.Now()
		refresh(ctx)

		require.Zero(t, time.Since(started), "time taken by the refresh that fails")
		require.Equal(t, byte(0x11), feeRecipientByte(t, s))
		require.True(t, capture.HasLog(map[string]any{
			"message": "Failed to obtain execution configuration",
			"error":   "failed to obtain execution configuration: source unavailable",
		}), "%v", capture.Entries())
	})
}

// TestFetchDeadline shows that with a timeout every request of a fetch has the deadline of the fetch, whatever
// the source, and that without one a request has none.
func TestFetchDeadline(t *testing.T) {
	const (
		httpURL = "https://config.example/execution"
		certURL = "file:///client.crt"
		keyURL  = "file:///client.key"
		caURL   = "file:///ca.crt"
	)

	tests := []struct {
		name    string
		url     string
		options []standard.Parameter
		timeout time.Duration
		// requested are the locations requested, in order.
		requested []string
	}{
		{
			name:      "StaticSource",
			url:       configURL,
			timeout:   fetchTimeout,
			requested: []string{configURL},
		},
		{
			name: "DynamicSourceWithCertificates",
			url:  httpURL,
			options: []standard.Parameter{
				standard.WithClientCertURL(certURL),
				standard.WithClientKeyURL(keyURL),
				standard.WithCACertURL(caURL),
			},
			timeout:   fetchTimeout,
			requested: []string{certURL, keyURL, caURL, httpURL},
		},
		{
			// The shortest timeout there is, which is still a timeout.
			name:      "ShortestTimeout",
			url:       configURL,
			timeout:   time.Nanosecond,
			requested: []string{configURL},
		},
		{
			name:      "StaticSourceWithoutTimeout",
			url:       configURL,
			requested: []string{configURL},
		},
		{
			name: "DynamicSourceWithoutTimeout",
			url:  httpURL,
			options: []standard.Parameter{
				standard.WithClientCertURL(certURL),
				standard.WithClientKeyURL(keyURL),
				standard.WithCACertURL(caURL),
			},
			requested: []string{certURL, keyURL, caURL, httpURL},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				majordomoSvc := newRecordingMajordomo()
				for _, location := range test.requested {
					majordomoSvc.respond(location, feeRecipient1)
				}
				params := newGoodParams()
				params.majordomo = majordomoSvc
				params.configURL = test.url
				params.timeout = test.timeout

				started := time.Now()
				_, err := standard.New(context.Background(), append(params.options(), test.options...)...)
				require.NoError(t, err)

				var requested []string
				for _, call := range majordomoSvc.calls {
					requested = append(requested, call.key)
					require.Equal(t, test.timeout != 0, call.hasDeadline, "deadline of the request for %s", call.key)
					if test.timeout != 0 {
						require.Equal(t, started.Add(test.timeout), call.deadline, "deadline of the request for %s", call.key)
					}
				}
				require.Equal(t, test.requested, requested)
			})
		})
	}
}
