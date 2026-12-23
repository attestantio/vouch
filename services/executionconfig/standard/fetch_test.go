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
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/attestantio/go-eth2-client/spec/bellatrix"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/attestantio/vouch/services/executionconfig/standard"
	"github.com/attestantio/vouch/testing/logger"
	"github.com/attestantio/vouch/util"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

const (
	configURL     = "file:///config.json"
	feeRecipient1 = `{"version":2,"fee_recipient":"0x1100000000000000000000000000000000000000"}`
	feeRecipient2 = `{"version":2,"fee_recipient":"0x2200000000000000000000000000000000000000"}`
)

// feeRecipient returns the first byte of the fee recipient the service resolves for a validator.
func feeRecipientByte(t *testing.T, s *standard.Service) byte {
	t.Helper()
	proposerConfig, err := s.ProposerConfig(context.Background(), nil, phase0.BLSPubKey{})
	require.NoError(t, err)

	return proposerConfig.FeeRecipient[0]
}

// TestSchedulesOneJobPerInstance shows that instances of different names share a scheduler, each with a job of its
// own that the scheduler's metrics count apart from the others.
func TestSchedulesOneJobPerInstance(t *testing.T) {
	recorder := &recordingScheduler{}
	for _, name := range []string{"blockrelay", "builderconfig"} {
		params := newGoodParams()
		params.name = name
		params.scheduler = recorder
		_, err := standard.New(context.Background(), params.options()...)
		require.NoError(t, err)
	}

	require.Equal(t, []string{"Fetch blockrelay execution configuration", "Fetch builderconfig execution configuration"}, recorder.names())
	for _, name := range recorder.names() {
		require.Equal(t, name, recorder.job(t, name).class)
	}
}

// TestJobName shows that a job name that is set is the name and the class of the job, and that an instance with one
// can share a scheduler with an instance that has the name that its name gives it.
func TestJobName(t *testing.T) {
	recorder := &recordingScheduler{}
	named := newGoodParams()
	named.scheduler = recorder
	_, err := standard.New(context.Background(), append(named.options(), standard.WithJobName("Fetch execution configuration"))...)
	require.NoError(t, err)
	unnamed := newGoodParams()
	unnamed.name = "builderconfig"
	unnamed.scheduler = recorder
	_, err = standard.New(context.Background(), unnamed.options()...)
	require.NoError(t, err)

	require.Equal(t, []string{"Fetch execution configuration", "Fetch builderconfig execution configuration"}, recorder.names())
	require.Equal(t, "Fetch execution configuration", recorder.job(t, "Fetch execution configuration").class)
	require.Equal(t, "Fetch builderconfig execution configuration", recorder.job(t, "Fetch builderconfig execution configuration").class)
}

// TestSameNameCannotShareScheduler shows that two instances of one name collide on their job name, which
// the scheduler requires to be unique.
func TestSameNameCannotShareScheduler(t *testing.T) {
	recorder := &recordingScheduler{}
	params := newGoodParams()
	params.scheduler = recorder
	_, err := standard.New(context.Background(), params.options()...)
	require.NoError(t, err)

	_, err = standard.New(context.Background(), params.options()...)
	require.EqualError(t, err, "failed to start execution config fetcher: job already exists")
}

// TestFetchRuntime shows that the next fetch is a quarter of an epoch and half a slot into the next epoch.
func TestFetchRuntime(t *testing.T) {
	chainTime := &fakeChainTime{}
	chainTime.setEpoch(5)
	recorder := &recordingScheduler{}
	params := newGoodParams()
	params.chainTime = chainTime
	params.scheduler = recorder
	_, err := standard.New(context.Background(), params.options()...)
	require.NoError(t, err)

	runtime, err := recorder.job(t, "Fetch blockrelay execution configuration").runtime(context.Background())
	require.NoError(t, err)
	// Epoch 6 starts 2304 seconds after genesis.  An epoch lasts 384 seconds and a slot 12.
	require.Equal(t, time.Unix(2304+96+6, 0), runtime)
}

// TestFetchStopsAtActiveUntil shows that the service makes no request from its active until epoch, and that
// the configuration it last fetched remains in use.
func TestFetchStopsAtActiveUntil(t *testing.T) {
	ctx := context.Background()
	chainTime := &fakeChainTime{}
	chainTime.setEpoch(8)
	majordomoSvc := newRecordingMajordomo()
	majordomoSvc.respond(configURL, feeRecipient1)
	recorder := &recordingScheduler{}
	params := newGoodParams()
	params.chainTime = chainTime
	params.majordomo = majordomoSvc
	params.scheduler = recorder
	params.configURL = configURL
	s, err := standard.New(ctx, append(params.options(), standard.WithActiveUntil(10))...)
	require.NoError(t, err)
	require.Equal(t, byte(0x11), feeRecipientByte(t, s))
	require.Equal(t, 1, majordomoSvc.requests(configURL))
	refresh := recorder.job(t, "Fetch blockrelay execution configuration").job

	// The epoch before the one in which fetching ends still fetches.
	majordomoSvc.respond(configURL, feeRecipient2)
	chainTime.setEpoch(9)
	refresh(ctx)
	require.Equal(t, 2, majordomoSvc.requests(configURL))
	require.Equal(t, byte(0x22), feeRecipientByte(t, s))

	// From the active until epoch nothing is requested, and the last configuration stays.
	majordomoSvc.respond(configURL, feeRecipient1)
	for _, epoch := range []phase0.Epoch{10, 11, 1000} {
		chainTime.setEpoch(epoch)
		refresh(ctx)
		require.Equal(t, 2, majordomoSvc.requests(configURL), "epoch %d", epoch)
		require.Equal(t, byte(0x22), feeRecipientByte(t, s), "epoch %d", epoch)
	}
}

// TestNoActiveUntilFetchesForever shows that without an active until epoch the service keeps fetching.
func TestNoActiveUntilFetchesForever(t *testing.T) {
	ctx := context.Background()
	chainTime := &fakeChainTime{}
	majordomoSvc := newRecordingMajordomo()
	majordomoSvc.respond(configURL, feeRecipient1)
	recorder := &recordingScheduler{}
	params := newGoodParams()
	params.chainTime = chainTime
	params.majordomo = majordomoSvc
	params.scheduler = recorder
	params.configURL = configURL
	s, err := standard.New(ctx, params.options()...)
	require.NoError(t, err)

	majordomoSvc.respond(configURL, feeRecipient2)
	chainTime.setEpoch(phase0.Epoch(1) << 40)
	recorder.job(t, "Fetch blockrelay execution configuration").job(ctx)
	require.Equal(t, byte(0x22), feeRecipientByte(t, s))
}

// TestFailedFetchKeepsConfiguration shows that a fetch that fails, however it does so, leaves the last good
// configuration in use.
func TestFailedFetchKeepsConfiguration(t *testing.T) {
	tests := []struct {
		name   string
		damage func(majordomoSvc *recordingMajordomo, accounts *switchableAccounts)
		// log is the message that the failure is logged with, and err the error that it logs.
		log string
		err string
	}{
		{
			name: "SourceFails",
			damage: func(majordomoSvc *recordingMajordomo, _ *switchableAccounts) {
				majordomoSvc.fail(configURL, errors.New("source unavailable"))
			},
			log: "Failed to obtain execution configuration",
			err: "failed to obtain execution configuration: source unavailable",
		},
		{
			name: "SourceReturnsJunk",
			damage: func(majordomoSvc *recordingMajordomo, _ *switchableAccounts) {
				majordomoSvc.respond(configURL, "junk")
			},
			log: "Failed to obtain execution configuration",
			err: "failed to unmarshal execution config: failed to unmarshal metadata: invalid character 'j' looking for beginning of value",
		},
		{
			name: "AccountsFail",
			damage: func(majordomoSvc *recordingMajordomo, accounts *switchableAccounts) {
				majordomoSvc.respond(configURL, feeRecipient2)
				accounts.setFailing(true)
			},
			log: "Failed to obtain validating accounts; falling back",
			err: "accounts unavailable",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx := context.Background()
			capture := logger.NewLogCapture()
			majordomoSvc := newRecordingMajordomo()
			majordomoSvc.respond(configURL, feeRecipient1)
			accounts := newSwitchableAccounts()
			recorder := &recordingScheduler{}
			params := newGoodParams()
			params.logLevel = zerolog.TraceLevel
			params.majordomo = majordomoSvc
			params.accounts = accounts
			params.scheduler = recorder
			params.configURL = configURL
			s, err := standard.New(ctx, params.options()...)
			require.NoError(t, err)
			require.Equal(t, byte(0x11), feeRecipientByte(t, s))

			test.damage(majordomoSvc, accounts)
			recorder.job(t, "Fetch blockrelay execution configuration").job(ctx)

			require.Equal(t, byte(0x11), feeRecipientByte(t, s))
			require.True(t, capture.HasLog(map[string]any{"message": test.log, "level": "error", "error": test.err}), "%v", capture.Entries())
		})
	}
}

// TestFirstFailedFetchUsesFallbacks shows that a service whose first fetch fails resolves from its fallbacks,
// and picks the configuration up once a fetch succeeds.
func TestFirstFailedFetchUsesFallbacks(t *testing.T) {
	ctx := context.Background()
	majordomoSvc := newRecordingMajordomo()
	majordomoSvc.fail(configURL, errors.New("source unavailable"))
	recorder := &recordingScheduler{}
	params := newGoodParams()
	params.majordomo = majordomoSvc
	params.scheduler = recorder
	params.configURL = configURL
	s, err := standard.New(ctx, params.options()...)
	require.NoError(t, err)
	require.Equal(t, byte(0x01), feeRecipientByte(t, s))

	majordomoSvc.respond(configURL, feeRecipient1)
	recorder.job(t, "Fetch blockrelay execution configuration").job(ctx)
	require.Equal(t, byte(0x11), feeRecipientByte(t, s))
}

// TestNoConfigURLMakesNoRequest shows that a service without a configuration URL asks for nothing.
func TestNoConfigURLMakesNoRequest(t *testing.T) {
	majordomoSvc := newRecordingMajordomo()
	params := newGoodParams()
	params.majordomo = majordomoSvc
	_, err := standard.New(context.Background(), params.options()...)
	require.NoError(t, err)

	require.Empty(t, majordomoSvc.calls)
}

// TestFetchDynamicSource shows what an HTTP source is sent: a POST of the validating public keys, with
// the client certificate, key and CA certificate when they are configured.
func TestFetchDynamicSource(t *testing.T) {
	const (
		url      = "https://config.example/execution"
		certURL  = "file:///client.crt"
		keyURL   = "file:///client.key"
		caURL    = "file:///ca.crt"
		wantBody = `["0x%x"]`
	)

	tests := []struct {
		name      string
		options   []standard.Parameter
		cert      any
		key       any
		ca        any
		failedKey string
		failure   string
	}{
		{
			name: "NoCertificates",
		},
		{
			name: "Certificates",
			options: []standard.Parameter{
				standard.WithClientCertURL(certURL),
				standard.WithClientKeyURL(keyURL),
				standard.WithCACertURL(caURL),
			},
			cert: []byte("CERT"),
			key:  []byte("KEY"),
			ca:   []byte("CA"),
		},
		{
			name: "CertificateWithoutCA",
			options: []standard.Parameter{
				standard.WithClientCertURL(certURL),
				standard.WithClientKeyURL(keyURL),
			},
			cert: []byte("CERT"),
			key:  []byte("KEY"),
		},
		{
			name: "CertificateFails",
			options: []standard.Parameter{
				standard.WithClientCertURL(certURL),
				standard.WithClientKeyURL(keyURL),
				standard.WithCACertURL(caURL),
			},
			failedKey: certURL,
			failure:   "failed to obtain client certificate: unavailable",
		},
		{
			name: "KeyFails",
			options: []standard.Parameter{
				standard.WithClientCertURL(certURL),
				standard.WithClientKeyURL(keyURL),
				standard.WithCACertURL(caURL),
			},
			failedKey: keyURL,
			failure:   "failed to obtain client key: unavailable",
		},
		{
			name: "CAFails",
			options: []standard.Parameter{
				standard.WithClientCertURL(certURL),
				standard.WithClientKeyURL(keyURL),
				standard.WithCACertURL(caURL),
			},
			failedKey: caURL,
			failure:   "failed to obtain client CA certificate: unavailable",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			capture := logger.NewLogCapture()
			account := newTestAccount(t)
			accounts := newSwitchableAccounts()
			accounts.AddAccount(1, account)
			majordomoSvc := newRecordingMajordomo()
			majordomoSvc.respond(url, feeRecipient1)
			majordomoSvc.respond(certURL, "CERT")
			majordomoSvc.respond(keyURL, "KEY")
			majordomoSvc.respond(caURL, "CA")
			if test.failedKey != "" {
				majordomoSvc.fail(test.failedKey, errors.New("unavailable"))
			}
			params := newGoodParams()
			params.logLevel = zerolog.TraceLevel
			params.majordomo = majordomoSvc
			params.accounts = accounts
			params.configURL = url
			options := append(params.options(), test.options...)
			s, err := standard.New(context.Background(), options...)
			require.NoError(t, err)

			if test.failure != "" {
				require.Equal(t, byte(0x01), feeRecipientByte(t, s))
				require.True(t, capture.HasLog(map[string]any{"message": "Failed to obtain execution configuration", "error": test.failure}), "%v", capture.Entries())
				return
			}
			require.Equal(t, byte(0x11), feeRecipientByte(t, s))
			call := majordomoSvc.lastCall(t, url)
			require.Equal(t, http.MethodPost, call.httpMethod)
			require.Equal(t, "application/json", call.mimeType)
			require.Equal(t, []byte(fmt.Sprintf(wantBody, util.ValidatorPubkey(account))), call.body)
			require.Equal(t, test.cert, call.clientCert)
			require.Equal(t, test.key, call.clientKey)
			require.Equal(t, test.ca, call.caCert)
		})
	}
}

// TestFetchStaticSource shows that a source that is not HTTP is requested without HTTP parameters.
func TestFetchStaticSource(t *testing.T) {
	majordomoSvc := newRecordingMajordomo()
	majordomoSvc.respond(configURL, feeRecipient1)
	params := newGoodParams()
	params.majordomo = majordomoSvc
	params.configURL = configURL
	_, err := standard.New(context.Background(), append(params.options(),
		standard.WithClientCertURL("file:///client.crt"),
		standard.WithClientKeyURL("file:///client.key"),
	)...)
	require.NoError(t, err)

	call := majordomoSvc.lastCall(t, configURL)
	require.Nil(t, call.httpMethod)
	require.Nil(t, call.body)
	require.Nil(t, call.clientCert)
	require.Equal(t, 0, majordomoSvc.requests("file:///client.crt"))
}

// TestProposerConfigDuringFetch uses the service from several goroutines at once, as it is in practice, so
// that the race detector sees any unguarded access to the configuration.
func TestProposerConfigDuringFetch(t *testing.T) {
	ctx := context.Background()
	majordomoSvc := newRecordingMajordomo()
	majordomoSvc.respond(configURL, feeRecipient1)
	recorder := &recordingScheduler{}
	params := newGoodParams()
	params.majordomo = majordomoSvc
	params.scheduler = recorder
	params.configURL = configURL
	s, err := standard.New(ctx, params.options()...)
	require.NoError(t, err)
	refresh := recorder.job(t, "Fetch blockrelay execution configuration").job

	var wg sync.WaitGroup
	wg.Go(func() {
		for range 100 {
			refresh(ctx)
		}
	})
	for range 3 {
		wg.Go(func() {
			for range 100 {
				_, err := s.ProposerConfig(ctx, nil, phase0.BLSPubKey{})
				require.NoError(t, err)
			}
		})
	}
	wg.Wait()
	require.Equal(t, bellatrix.ExecutionAddress{0x11}, mustFeeRecipient(t, s))
}

func mustFeeRecipient(t *testing.T, s *standard.Service) bellatrix.ExecutionAddress {
	t.Helper()
	proposerConfig, err := s.ProposerConfig(context.Background(), nil, phase0.BLSPubKey{})
	require.NoError(t, err)

	return proposerConfig.FeeRecipient
}
