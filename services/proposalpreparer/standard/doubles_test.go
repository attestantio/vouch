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
	"sync"
	"testing"
	"time"

	apiv1 "github.com/attestantio/go-eth2-client/api/v1"
	"github.com/attestantio/go-eth2-client/spec/bellatrix"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/attestantio/vouch/services/beaconblockproposer"
	"github.com/stretchr/testify/require"
	e2types "github.com/wealdtech/go-eth2-types/v2"
	keystorev4 "github.com/wealdtech/go-eth2-wallet-encryptor-keystorev4"
	nd "github.com/wealdtech/go-eth2-wallet-nd/v2"
	scratch "github.com/wealdtech/go-eth2-wallet-store-scratch"
	e2wtypes "github.com/wealdtech/go-eth2-wallet-types/v2"
)

// slotChainTime is a chain time that stands at a settable slot, with 12 second slots and 32 slot epochs.
type slotChainTime struct {
	slot phase0.Slot
}

func (c *slotChainTime) CurrentSlot() phase0.Slot   { return c.slot }
func (c *slotChainTime) CurrentEpoch() phase0.Epoch { return c.SlotToEpoch(c.slot) }
func (*slotChainTime) GenesisTime() time.Time       { return time.Unix(0, 0) }
func (c *slotChainTime) StartOfSlot(slot phase0.Slot) time.Time {
	return c.GenesisTime().Add(time.Duration(slot) * 12 * time.Second)
}

func (c *slotChainTime) StartOfEpoch(epoch phase0.Epoch) time.Time {
	return c.StartOfSlot(c.FirstSlotOfEpoch(epoch))
}
func (*slotChainTime) SlotToEpoch(slot phase0.Slot) phase0.Epoch { return phase0.Epoch(slot / 32) }
func (*slotChainTime) FirstSlotOfEpoch(epoch phase0.Epoch) phase0.Slot {
	return phase0.Slot(epoch * 32)
}
func (*slotChainTime) HardForkEpoch(context.Context, string) phase0.Epoch { return 0 }

// feeRecipientProvider is an execution configuration provider that gives every validator the same fee
// recipient, and counts the requests.
type feeRecipientProvider struct {
	feeRecipient bellatrix.ExecutionAddress
	mutex        sync.Mutex
	requests     int
}

func (p *feeRecipientProvider) ProposerConfig(_ context.Context,
	_ e2wtypes.Account,
	_ phase0.BLSPubKey,
) (
	*beaconblockproposer.ProposerConfig,
	error,
) {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	p.requests++

	return &beaconblockproposer.ProposerConfig{FeeRecipient: p.feeRecipient}, nil
}

func (p *feeRecipientProvider) requestCount() int {
	p.mutex.Lock()
	defer p.mutex.Unlock()

	return p.requests
}

// scriptedSubmitter is a proposal preparations submitter that returns a set error, and keeps what it was given.
type scriptedSubmitter struct {
	address  string
	err      error
	mutex    sync.Mutex
	received [][]*apiv1.ProposalPreparation
}

func (*scriptedSubmitter) Name() string      { return "scripted" }
func (s *scriptedSubmitter) Address() string { return s.address }
func (*scriptedSubmitter) IsActive() bool    { return true }
func (*scriptedSubmitter) IsSynced() bool    { return true }

func (s *scriptedSubmitter) SubmitProposalPreparations(_ context.Context, preparations []*apiv1.ProposalPreparation) error {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	s.received = append(s.received, preparations)

	return s.err
}

func (s *scriptedSubmitter) submissions() [][]*apiv1.ProposalPreparation {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	return append([][]*apiv1.ProposalPreparation(nil), s.received...)
}

// newTestAccount creates an account with a random key.
func newTestAccount(t *testing.T, name string) e2wtypes.Account {
	t.Helper()
	ctx := context.Background()

	require.NoError(t, e2types.InitBLS())
	wallet, err := nd.CreateWallet(ctx, "Test wallet", scratch.New(), keystorev4.New())
	require.NoError(t, err)
	require.NoError(t, wallet.(e2wtypes.WalletLocker).Unlock(ctx, nil))
	key, err := e2types.GenerateBLSPrivateKey()
	require.NoError(t, err)
	account, err := wallet.(e2wtypes.WalletAccountImporter).ImportAccount(ctx, name, key.Marshal(), []byte("pass"))
	require.NoError(t, err)

	return account
}
