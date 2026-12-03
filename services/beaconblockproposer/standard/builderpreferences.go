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

package standard

import (
	"context"
	"net/url"
	"time"

	"github.com/attestantio/go-eth2-client/api"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/attestantio/vouch/services/beaconblockproposer"
	"github.com/attestantio/vouch/util"
	"github.com/pkg/errors"
	e2wtypes "github.com/wealdtech/go-eth2-wallet-types/v2"
)

// builderPreferenceKey identifies a direct builder's request authorization for a proposal.
// Entries may share a URL, so the authorization data is part of the key.
type builderPreferenceKey struct {
	slot     phase0.Slot
	pubkey   phase0.BLSPubKey
	url      string
	authData string
}

// builderPreference is the pre-signed authorization for a direct builder, and whether the
// preferences carrying it have reached the builder through a beacon node.
type builderPreference struct {
	auth                *gloas.SignedBuilderRequestAuth
	maxExecutionPayment phase0.Gwei
	reached             bool
	warned              bool
}

func newBuilderPreferenceKey(slot phase0.Slot, pubkey phase0.BLSPubKey, builder *beaconblockproposer.EPBSBuilder) builderPreferenceKey {
	return builderPreferenceKey{slot: slot, pubkey: pubkey, url: builder.URL, authData: string(builder.AuthData)}
}

type builderPreferencesDuty struct {
	slot   phase0.Slot
	pubkey phase0.BLSPubKey
}

// PublishBuilderPreferences signs a request authorization for the proposal slot for each of the
// supplied direct builders of the account, and submits its builder preferences through the beacon
// nodes.  The proposal for the slot reuses the signed authorizations.  Entries that have not
// reached their builder are retried at most once per slot until the proposal slot starts.
// Publications run one at a time, which bounds the signing load they add and keeps an older
// attempt from recording its outcome over a newer one.  Failures are logged, as builder
// preferences are optional.
func (s *Service) PublishBuilderPreferences(ctx context.Context,
	account e2wtypes.Account,
	slot phase0.Slot,
	builders []*beaconblockproposer.EPBSBuilder,
) {
	// Some beacon nodes reject an empty submission, so make none.
	if s.builderPreferencesSubmitter == nil || len(builders) == 0 {
		return
	}
	for i, builder := range builders {
		if builder == nil {
			s.log.Warn().Uint64("proposal_slot", uint64(slot)).Int("direct_builder", i).Msg("Direct builder is missing; not publishing builder preferences")
			return
		}
	}
	pubkey := util.ValidatorPubkey(account)
	// Claim before waiting, so at most one goroutine per duty waits each slot.  Acquire fails only
	// once the proposal slot has started, when no attempt is allowed anyway.
	claimed, first := s.claimBuilderPreferencesAttempt(slot, pubkey)
	if !claimed {
		return
	}
	log := s.log.With().Uint64("proposal_slot", uint64(slot)).Logger()
	ctx, cancel := context.WithDeadline(ctx, s.chainTime.StartOfSlot(slot))
	defer cancel()
	// The caller's deadline can be earlier.
	deadline, _ := ctx.Deadline()
	if err := s.builderPreferencesPublications.Acquire(ctx, 1); err != nil {
		log.Debug().Err(err).Msg("Builder preferences publication did not start before the proposal slot")
		return
	}
	defer s.builderPreferencesPublications.Release(1)
	auths, err := s.builderRequestAuths(ctx, account, slot, builders)
	if err != nil {
		err = errors.Wrap(err, "failed to sign direct-builder request authorization")
		// Warn once per duty; later attempts, and signings cut off at the proposal slot, log at debug.
		if first && ctx.Err() == nil {
			log.Warn().Err(err).Msg("Failed to sign builder preferences")
		} else {
			log.Debug().Err(err).Msg("Failed to sign builder preferences")
		}
		return
	}
	entries := s.unreachedBuilderPreferences(slot, pubkey, builders, auths)
	if len(entries) == 0 {
		return
	}
	outcomes := s.builderPreferencesSubmitter.SubmitBuilderPreferences(ctx, entries)
	// A submitter can see the deadline pass before ctx reports it.
	s.recordBuilderPreferences(entries, outcomes, ctx.Err() != nil || !time.Now().Before(deadline))
}

// claimBuilderPreferencesAttempt prunes passed slots, and reports whether the proposal slot is
// still ahead and the duty has not yet been attempted in the current slot, and whether this is the
// duty's first attempt.
func (s *Service) claimBuilderPreferencesAttempt(slot phase0.Slot, pubkey phase0.BLSPubKey) (bool, bool) {
	currentSlot := s.chainTime.CurrentSlot()
	s.builderPreferencesMu.Lock()
	defer s.builderPreferencesMu.Unlock()

	for key := range s.builderPreferences {
		if key.slot < currentSlot {
			delete(s.builderPreferences, key)
		}
	}
	for duty := range s.builderPreferencesAttempts {
		if duty.slot < currentSlot {
			delete(s.builderPreferencesAttempts, duty)
		}
	}
	if slot <= currentSlot {
		return false, false
	}
	duty := builderPreferencesDuty{slot: slot, pubkey: pubkey}
	attempted, exists := s.builderPreferencesAttempts[duty]
	if exists && attempted == currentSlot {
		return false, false
	}
	s.builderPreferencesAttempts[duty] = currentSlot

	return true, !exists
}

// unreachedBuilderPreferences stores the signed authorizations, and returns the entries that have
// not yet reached their builder with the current authorization and payment.
func (s *Service) unreachedBuilderPreferences(slot phase0.Slot,
	pubkey phase0.BLSPubKey,
	builders []*beaconblockproposer.EPBSBuilder,
	auths []*gloas.SignedBuilderRequestAuth,
) []*gloas.BuilderPreferencesEntry {
	s.builderPreferencesMu.Lock()
	defer s.builderPreferencesMu.Unlock()

	entries := make([]*gloas.BuilderPreferencesEntry, 0, len(builders))
	for i, builder := range builders {
		key := newBuilderPreferenceKey(slot, pubkey, builder)
		preference, exists := s.builderPreferences[key]
		if !exists || preference.maxExecutionPayment != builder.MaxExecutionPayment {
			preference = &builderPreference{auth: auths[i], maxExecutionPayment: builder.MaxExecutionPayment}
			s.builderPreferences[key] = preference
		}
		if preference.reached {
			continue
		}
		entries = append(entries, &gloas.BuilderPreferencesEntry{
			ProposerPubkey:      pubkey,
			URL:                 []byte(builder.URL),
			Auth:                preference.auth,
			MaxExecutionPayment: builder.MaxExecutionPayment,
		})
	}

	return entries
}

// recordBuilderPreferences records which submitted entries reached their builder, and warns once
// for each entry that did not, unless the publication was cut off.  Node errors can echo builder
// URLs, so only hosts are logged.
func (s *Service) recordBuilderPreferences(entries []*gloas.BuilderPreferencesEntry, outcomes map[string]error, cutOff bool) {
	keys := make([]builderPreferenceKey, len(entries))
	for i, entry := range entries {
		keys[i] = builderPreferenceKey{
			slot:     entry.Auth.Message.Slot,
			pubkey:   entry.ProposerPubkey,
			url:      string(entry.URL),
			authData: string(entry.Auth.Message.Data),
		}
	}
	reached := make([]bool, len(entries))
	warn := make([]bool, len(entries))
	s.builderPreferencesMu.Lock()
	for i, key := range keys {
		preference, exists := s.builderPreferences[key]
		if !exists {
			continue
		}
		for _, err := range outcomes {
			if builderPreferenceReached(err, i) {
				preference.reached = true
				break
			}
		}
		reached[i] = preference.reached
		warn[i] = !preference.reached && !preference.warned && !cutOff
		preference.warned = preference.warned || warn[i]
	}
	s.builderPreferencesMu.Unlock()

	// Log outside the lock, which the proposal path also takes.
	for i, key := range keys {
		log := s.log.With().Uint64("proposal_slot", uint64(key.slot)).Str("builder", builderHost(key.url)).Logger()
		switch {
		case reached[i]:
			log.Trace().Msg("Builder preferences reached direct builder")
		case warn[i]:
			log.Warn().Int("beacon_nodes", len(outcomes)).Msg("Builder preferences did not reach direct builder")
		default:
			log.Debug().Msg("Builder preferences still did not reach direct builder")
		}
	}
}

// builderPreferenceReached reports whether a node's submission outcome shows that the entry at
// index reached its builder.  A rejection that lists failures counts the unlisted entries as
// reached, unless the node reported failures that name no entry.
func builderPreferenceReached(err error, index int) bool {
	if err == nil {
		return true
	}
	var indexedErr *api.IndexedError
	if !errors.As(err, &indexedErr) || indexedErr.Dropped > 0 {
		return false
	}
	for _, failure := range indexedErr.Failures {
		if failure.Index == index {
			return false
		}
	}

	return true
}

// builderHost returns the host of a builder URL, without any credentials or path.
func builderHost(builderURL string) string {
	parsed, err := url.Parse(builderURL)
	if err != nil {
		return ""
	}

	return parsed.Host
}
