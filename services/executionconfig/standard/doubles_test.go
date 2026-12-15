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
	"sync"
	"testing"
	"time"

	"github.com/attestantio/go-eth2-client/spec/phase0"
	mockaccountmanager "github.com/attestantio/vouch/services/accountmanager/mock"
	"github.com/attestantio/vouch/services/scheduler"
	"github.com/attestantio/vouch/testutil"
	"github.com/stretchr/testify/require"
	e2wtypes "github.com/wealdtech/go-eth2-wallet-types/v2"
	majordomo "github.com/wealdtech/go-majordomo"
	httpconfidant "github.com/wealdtech/go-majordomo/confidants/http"
)

// periodicJob is a periodic job as scheduled.
type periodicJob struct {
	class   string
	name    string
	runtime scheduler.RuntimeFunc
	job     scheduler.JobFunc
}

// recordingScheduler keeps the periodic jobs it is given, so that a test can run them on demand.
type recordingScheduler struct {
	err   error
	mutex sync.Mutex
	jobs  []*periodicJob
}

func (s *recordingScheduler) SchedulePeriodicJob(_ context.Context,
	class string,
	name string,
	runtime scheduler.RuntimeFunc,
	job scheduler.JobFunc,
) error {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if s.err != nil {
		return s.err
	}
	for _, existing := range s.jobs {
		if existing.name == name {
			return scheduler.ErrJobAlreadyExists
		}
	}
	s.jobs = append(s.jobs, &periodicJob{class: class, name: name, runtime: runtime, job: job})

	return nil
}

// names returns the names of the scheduled jobs.
func (s *recordingScheduler) names() []string {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	names := make([]string, 0, len(s.jobs))
	for _, job := range s.jobs {
		names = append(names, job.name)
	}

	return names
}

// job returns the scheduled job with the given name.
func (s *recordingScheduler) job(t *testing.T, name string) *periodicJob {
	t.Helper()
	s.mutex.Lock()
	defer s.mutex.Unlock()
	for _, job := range s.jobs {
		if job.name == name {
			return job
		}
	}
	require.Failf(t, "no such job", "no job named %q", name)

	return nil
}

func (*recordingScheduler) ScheduleJob(context.Context, string, string, time.Time, scheduler.JobFunc) error {
	return nil
}
func (*recordingScheduler) CancelJob(context.Context, string) error   { return nil }
func (*recordingScheduler) CancelJobIfExists(context.Context, string) {}
func (*recordingScheduler) CancelJobs(context.Context, string)        {}
func (*recordingScheduler) RunJob(context.Context, string) error      { return nil }
func (*recordingScheduler) JobExists(context.Context, string) bool    { return false }
func (*recordingScheduler) RunJobIfExists(context.Context, string)    {}
func (*recordingScheduler) ListJobs(context.Context) []string         { return nil }

// fakeChainTime is a chain time with a settable epoch, genesis at the Unix epoch, and 12 second slots in 32 slot epochs.
type fakeChainTime struct {
	mutex sync.Mutex
	epoch phase0.Epoch
}

func (c *fakeChainTime) setEpoch(epoch phase0.Epoch) {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	c.epoch = epoch
}

func (c *fakeChainTime) CurrentEpoch() phase0.Epoch {
	c.mutex.Lock()
	defer c.mutex.Unlock()

	return c.epoch
}

func (c *fakeChainTime) CurrentSlot() phase0.Slot { return c.FirstSlotOfEpoch(c.CurrentEpoch()) }
func (*fakeChainTime) GenesisTime() time.Time     { return time.Unix(0, 0) }
func (c *fakeChainTime) StartOfSlot(slot phase0.Slot) time.Time {
	return c.GenesisTime().Add(time.Duration(slot) * 12 * time.Second)
}
func (c *fakeChainTime) StartOfEpoch(epoch phase0.Epoch) time.Time {
	return c.StartOfSlot(c.FirstSlotOfEpoch(epoch))
}
func (*fakeChainTime) SlotToEpoch(slot phase0.Slot) phase0.Epoch { return phase0.Epoch(slot / 32) }
func (*fakeChainTime) FirstSlotOfEpoch(epoch phase0.Epoch) phase0.Slot {
	return phase0.Slot(epoch * 32)
}
func (*fakeChainTime) HardForkEpoch(context.Context, string) phase0.Epoch { return 0 }

// majordomoCall is a request to majordomo, with the values that the HTTP confidant would act upon.
type majordomoCall struct {
	key        string
	httpMethod any
	mimeType   any
	body       any
	clientCert any
	clientKey  any
	caCert     any
	// at is when the request was made.
	at time.Time
	// deadline is when the request has to be done, if it has to be.
	deadline    time.Time
	hasDeadline bool
}

// recordingMajordomo serves canned responses by key, and records the requests.
type recordingMajordomo struct {
	mutex     sync.Mutex
	responses map[string][]byte
	errs      map[string]error
	// hanging are the keys whose requests wait for their context to end, as one to an unresponsive server does, and
	// then fail as the HTTP confidant does for a request that it could not complete: with majordomo.ErrNotFound, and
	// not with the error of the context.  A test hangs only a key that majordomo ends a request to when its context ends:
	// not a file, an AWS secret, nor the read of a client certificate from an HTTP location, which it makes without the
	// context.
	hanging map[string]bool
	// delay is how long a request that does not hang takes, as one to a slow server does.  It moves the time on, so a
	// test that sets it runs in a synctest bubble.
	delay time.Duration
	calls []majordomoCall
}

func newRecordingMajordomo() *recordingMajordomo {
	return &recordingMajordomo{
		responses: make(map[string][]byte),
		errs:      make(map[string]error),
		hanging:   make(map[string]bool),
	}
}

// respond sets the response to a key, clearing any error or hang for it.
func (m *recordingMajordomo) respond(key string, response string) {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	m.responses[key] = []byte(response)
	delete(m.errs, key)
	delete(m.hanging, key)
}

// fail sets the error returned for a key, clearing any hang for it.
func (m *recordingMajordomo) fail(key string, err error) {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	m.errs[key] = err
	delete(m.hanging, key)
}

// hang makes requests for a key wait until their context ends, and then fail with majordomo.ErrNotFound.
func (m *recordingMajordomo) hang(key string) {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	m.hanging[key] = true
}

// requests returns the number of requests made for a key.
func (m *recordingMajordomo) requests(key string) int {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	count := 0
	for _, call := range m.calls {
		if call.key == key {
			count++
		}
	}

	return count
}

// lastCall returns the latest request made for a key.
func (m *recordingMajordomo) lastCall(t *testing.T, key string) majordomoCall {
	t.Helper()
	m.mutex.Lock()
	defer m.mutex.Unlock()
	for i := len(m.calls) - 1; i >= 0; i-- {
		if m.calls[i].key == key {
			return m.calls[i]
		}
	}
	require.Failf(t, "no request", "no request made for %q", key)

	return majordomoCall{}
}

func (m *recordingMajordomo) Fetch(ctx context.Context, key string) ([]byte, error) {
	deadline, hasDeadline := ctx.Deadline()
	m.mutex.Lock()
	m.calls = append(m.calls, majordomoCall{
		key:         key,
		httpMethod:  ctx.Value(&httpconfidant.HTTPMethod{}),
		mimeType:    ctx.Value(&httpconfidant.MIMEType{}),
		body:        ctx.Value(&httpconfidant.Body{}),
		clientCert:  ctx.Value(&httpconfidant.ClientCert{}),
		clientKey:   ctx.Value(&httpconfidant.ClientKey{}),
		caCert:      ctx.Value(&httpconfidant.CACert{}),
		at:          time.Now(),
		deadline:    deadline,
		hasDeadline: hasDeadline,
	})
	hanging := m.hanging[key]
	err, failing := m.errs[key]
	response := m.responses[key]
	delay := m.delay
	m.mutex.Unlock()

	// Wait without the lock, so that the test can use the double meanwhile.
	if hanging {
		<-ctx.Done()

		return nil, majordomo.ErrNotFound
	}
	time.Sleep(delay)
	if failing {
		return nil, err
	}

	return response, nil
}

// newTestAccount creates an account.
func newTestAccount(t *testing.T) e2wtypes.Account {
	t.Helper()
	accounts, err := testutil.CreateTestWalletAndAccounts([]phase0.ValidatorIndex{0}, testutil.TestAccountKey)
	require.NoError(t, err)

	return accounts[0]
}

// switchableAccounts is a validating accounts provider that can be told to fail.
type switchableAccounts struct {
	*mockaccountmanager.ValidatingAccountsProvider
	mutex   sync.Mutex
	failing bool
}

func newSwitchableAccounts() *switchableAccounts {
	return &switchableAccounts{ValidatingAccountsProvider: mockaccountmanager.NewValidatingAccountsProvider()}
}

func (a *switchableAccounts) setFailing(failing bool) {
	a.mutex.Lock()
	defer a.mutex.Unlock()
	a.failing = failing
}

func (a *switchableAccounts) ValidatingAccountsForEpoch(ctx context.Context, epoch phase0.Epoch) (map[phase0.ValidatorIndex]e2wtypes.Account, error) {
	a.mutex.Lock()
	failing := a.failing
	a.mutex.Unlock()
	if failing {
		return nil, errors.New("accounts unavailable")
	}

	return a.ValidatingAccountsProvider.ValidatingAccountsForEpoch(ctx, epoch)
}
