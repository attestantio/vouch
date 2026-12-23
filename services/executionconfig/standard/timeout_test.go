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
	"cmp"
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/attestantio/vouch/services/executionconfig/standard"
	"github.com/attestantio/vouch/testing/logger"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
	majordomo "github.com/wealdtech/go-majordomo"
)

const fetchTimeout = 5 * time.Second

// httpsConfigURL is the location of the configuration for a test that shows a request ending at the deadline.
// Majordomo ends a request to it when its context ends: the HTTP confidant does for a request that has options in its
// context, as the one for the configuration has.  The file confidant does not, so a file would show a bound that
// majordomo does not give.
const httpsConfigURL = "https://config.example/execution"

// TestFirstFetchTimeout shows that a first fetch that outlasts the timeout ends at it, and that the service then
// resolves from its fallbacks.  Each test runs in a synctest bubble, whose clock moves when everything waits, so
// that the time that the fetch took is exact.
func TestFirstFetchTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		capture := logger.NewLogCapture()
		majordomoSvc := newRecordingMajordomo()
		majordomoSvc.hang(httpsConfigURL)
		params := newGoodParams()
		params.logLevel = zerolog.TraceLevel
		params.majordomo = majordomoSvc
		params.configURL = httpsConfigURL
		params.timeout = fetchTimeout

		started := time.Now()
		s, err := standard.New(context.Background(), params.options()...)
		require.NoError(t, err)

		require.Equal(t, fetchTimeout, time.Since(started), "time taken by the first fetch")
		require.Equal(t, 1, majordomoSvc.requests(httpsConfigURL))
		require.Equal(t, byte(0x01), feeRecipientByte(t, s))
		require.True(t, capture.HasLog(map[string]any{
			"message": "Failed to obtain execution configuration",
			"level":   "error",
			"error":   "failed to obtain execution configuration: timed out after 5s: key not known",
		}), "%v", capture.Entries())
	})
}

// TestTimeoutIsReportedAsATimeout shows that a request that fails because the fetch ran out of time is reported as
// that, whichever request of the fetch it is, and that the report keeps the error of the request.  The HTTP confidant
// of majordomo fails a request that it could not complete, a timeout among them, with the error for a key that is not
// known, as the double does, so the error alone does not say.  A request that fails before the timeout has its own
// error.
func TestTimeoutIsReportedAsATimeout(t *testing.T) {
	// The locations that do not answer are those that majordomo ends a request to when its context ends.  They are those
	// of the Google secret manager for a static source and for the certificates and the key, as the read of a client
	// certificate from an HTTP location is made without the context, and that of a key from one is refused.
	const (
		secretURL = "gsm://vouch@project/config"
		certURL   = "gsm://vouch@project/client-cert"
		keyURL    = "gsm://vouch@project/client-key"
		caURL     = "gsm://vouch@project/ca-cert"
	)
	certificates := []standard.Parameter{
		standard.WithClientCertURL(certURL),
		standard.WithClientKeyURL(keyURL),
		standard.WithCACertURL(caURL),
	}

	tests := []struct {
		name    string
		url     string
		options []standard.Parameter
		// timeout is the timeout of the fetch, which is fetchTimeout if the case has none.
		timeout time.Duration
		// hang is the location that does not answer, and fail the one that is not known.
		hang string
		fail string
		err  string
	}{
		{
			name: "StaticSource",
			url:  secretURL,
			hang: secretURL,
			err:  "failed to obtain execution configuration: timed out after 5s: key not known",
		},
		{
			name: "DynamicSource",
			url:  httpsConfigURL,
			hang: httpsConfigURL,
			err:  "failed to obtain execution configuration: timed out after 5s: key not known",
		},
		{
			name:    "ClientCertificate",
			url:     httpsConfigURL,
			options: certificates,
			hang:    certURL,
			err:     "failed to obtain client certificate: timed out after 5s: key not known",
		},
		{
			name:    "ClientKey",
			url:     httpsConfigURL,
			options: certificates,
			hang:    keyURL,
			err:     "failed to obtain client key: timed out after 5s: key not known",
		},
		{
			name:    "CACertificate",
			url:     httpsConfigURL,
			options: certificates,
			hang:    caURL,
			err:     "failed to obtain client CA certificate: timed out after 5s: key not known",
		},
		{
			// The shortest timeout there is, which is still a timeout.
			name:    "ShortestTimeout",
			url:     httpsConfigURL,
			timeout: time.Nanosecond,
			hang:    httpsConfigURL,
			err:     "failed to obtain execution configuration: timed out after 1ns: key not known",
		},
		{
			// A file that is not there fails at once, with the error that majordomo gives for it.
			name: "MissingFileBeforeTheTimeout",
			url:  configURL,
			fail: configURL,
			err:  "failed to obtain execution configuration: key not known",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				capture := logger.NewLogCapture()
				majordomoSvc := newRecordingMajordomo()
				if test.hang != "" {
					majordomoSvc.hang(test.hang)
				}
				if test.fail != "" {
					majordomoSvc.fail(test.fail, majordomo.ErrNotFound)
				}
				params := newGoodParams()
				params.logLevel = zerolog.TraceLevel
				params.majordomo = majordomoSvc
				params.configURL = test.url
				params.timeout = cmp.Or(test.timeout, fetchTimeout)

				_, err := standard.New(context.Background(), append(params.options(), test.options...)...)
				require.NoError(t, err)

				require.True(t, capture.HasLog(map[string]any{
					"message": "Failed to obtain execution configuration",
					"level":   "error",
					"error":   test.err,
				}), "%v", capture.Entries())
			})
		})
	}
}

// TestCallerEndingIsNotTheTimeout shows that a request that fails because the caller ended the fetch is not reported
// as a timeout of the fetch: not when the caller cancels it before the timeout, and not when the caller has a deadline
// and the fetch has no timeout of its own.
func TestCallerEndingIsNotTheTimeout(t *testing.T) {
	tests := []struct {
		name    string
		timeout time.Duration
		// context returns the context of the caller, which ends a second into the fetch.
		context func() (context.Context, context.CancelFunc)
	}{
		{
			name:    "CancelledBeforeTheTimeout",
			timeout: fetchTimeout,
			context: func() (context.Context, context.CancelFunc) {
				ctx, cancel := context.WithCancel(context.Background())
				time.AfterFunc(time.Second, cancel)

				return ctx, cancel
			},
		},
		{
			name: "DeadlineWithoutTimeout",
			context: func() (context.Context, context.CancelFunc) {
				return context.WithTimeout(context.Background(), time.Second)
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				capture := logger.NewLogCapture()
				majordomoSvc := newRecordingMajordomo()
				majordomoSvc.hang(httpsConfigURL)
				params := newGoodParams()
				params.logLevel = zerolog.TraceLevel
				params.majordomo = majordomoSvc
				params.configURL = httpsConfigURL
				params.timeout = test.timeout

				ctx, cancel := test.context()
				defer cancel()
				_, err := standard.New(ctx, params.options()...)
				require.NoError(t, err)

				require.True(t, capture.HasLog(map[string]any{
					"message": "Failed to obtain execution configuration",
					"level":   "error",
					"error":   "failed to obtain execution configuration: key not known",
				}), "%v", capture.Entries())
			})
		})
	}
}

// TestRefreshTimeout shows that a refresh that outlasts the timeout ends at it, and that the configuration fetched
// before stays in use.
func TestRefreshTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		majordomoSvc := newRecordingMajordomo()
		majordomoSvc.respond(httpsConfigURL, feeRecipient1)
		recorder := &recordingScheduler{}
		params := newGoodParams()
		params.majordomo = majordomoSvc
		params.scheduler = recorder
		params.configURL = httpsConfigURL
		params.timeout = fetchTimeout
		s, err := standard.New(ctx, params.options()...)
		require.NoError(t, err)
		require.Equal(t, byte(0x11), feeRecipientByte(t, s))

		majordomoSvc.hang(httpsConfigURL)
		started := time.Now()
		recorder.job(t, "Fetch blockrelay execution configuration").job(ctx)

		require.Equal(t, fetchTimeout, time.Since(started), "time taken by the refresh")
		require.Equal(t, 2, majordomoSvc.requests(httpsConfigURL))
		require.Equal(t, byte(0x11), feeRecipientByte(t, s))

		// The next refresh is bounded afresh, and takes the configuration once the server answers.
		majordomoSvc.respond(httpsConfigURL, feeRecipient2)
		recorder.job(t, "Fetch blockrelay execution configuration").job(ctx)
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
		majordomoSvc.respond(httpsConfigURL, feeRecipient1)
		recorder := &recordingScheduler{}
		params := newGoodParams()
		params.logLevel = zerolog.TraceLevel
		params.majordomo = majordomoSvc
		params.scheduler = recorder
		params.configURL = httpsConfigURL
		params.timeout = fetchTimeout
		s, err := standard.New(ctx, params.options()...)
		require.NoError(t, err)
		refresh := recorder.job(t, "Fetch blockrelay execution configuration").job

		majordomoSvc.hang(httpsConfigURL)
		refresh(ctx)

		majordomoSvc.fail(httpsConfigURL, errors.New("source unavailable"))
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
// the source, and that without one a request has none.  Each request takes a second, so the later requests of a fetch
// are made when the time has moved on, and a deadline that is set for each request is told from one for the fetch.
// The test looks at the context that majordomo is given, and not at what the confidant of a location does with it, so
// the locations are any.
func TestFetchDeadline(t *testing.T) {
	const (
		httpURL         = "https://config.example/execution"
		certURL         = "file:///client.crt"
		keyURL          = "file:///client.key"
		caURL           = "file:///ca.crt"
		requestDuration = time.Second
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
				majordomoSvc.delay = requestDuration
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
				for i, call := range majordomoSvc.calls {
					requested = append(requested, call.key)
					require.Equal(t, started.Add(time.Duration(i)*requestDuration), call.at, "time of the request for %s", call.key)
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
