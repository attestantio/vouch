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

	"github.com/attestantio/go-eth2-client/spec/gloas"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/attestantio/vouch/services/beaconblockproposer"
	"github.com/attestantio/vouch/util"
	"github.com/pkg/errors"
	e2wtypes "github.com/wealdtech/go-eth2-wallet-types/v2"
	"golang.org/x/sync/errgroup"
)

func (s *Service) builderConfig(ctx context.Context, duty *beaconblockproposer.Duty) (*gloas.BuilderConfig, error) {
	resolved := &beaconblockproposer.EPBSBuilderConfig{
		BuilderBoostFactor: beaconblockproposer.DefaultBuilderBoostFactor,
		Builders:           make([]*beaconblockproposer.EPBSBuilder, 0),
	}
	proposerConfig, err := s.executionConfigProvider.ProposerConfig(ctx, duty.Account(), util.ValidatorPubkey(duty.Account()))
	if err != nil {
		return nil, errors.Wrap(err, "failed to obtain ePBS builder configuration")
	}
	if proposerConfig != nil && proposerConfig.EPBSBuilderConfig != nil {
		resolved = proposerConfig.EPBSBuilderConfig
	}

	config := &gloas.BuilderConfig{
		MinBid:             resolved.MinBid,
		BuilderBoostFactor: resolved.BuilderBoostFactor,
		Builders:           make([]*gloas.BuilderEntry, len(resolved.Builders)),
	}
	for i, builder := range resolved.Builders {
		if builder == nil {
			return nil, errors.Errorf("direct builder %d is missing", i)
		}
	}
	auths, err := s.builderRequestAuths(ctx, duty.Account(), duty.Slot(), resolved.Builders)
	if err != nil {
		// Local and P2P bids do not need the authorization, so the proposal goes ahead without
		// direct builders.  The signer only sees the message root, so its error cannot hold
		// the authorization data.
		s.log.Warn().Err(errors.Wrap(err, "failed to sign direct-builder request authorization")).
			Msg("Failed to sign direct-builder request authorization; proposing without direct builders")
		config.Builders = make([]*gloas.BuilderEntry, 0)

		return config, nil
	}
	for i, builder := range resolved.Builders {
		config.Builders[i] = &gloas.BuilderEntry{
			URL:                 append([]byte(nil), []byte(builder.URL)...),
			Auth:                auths[i],
			BuilderPubkeys:      append([]phase0.BLSPubKey(nil), builder.BuilderPubkeys...),
			MaxExecutionPayment: builder.MaxExecutionPayment,
			MinBid:              builder.MinBid,
			BuilderBoostFactor:  builder.BuilderBoostFactor,
		}
	}

	return config, nil
}

// builderRequestAuths returns one request authorization per builder for the slot, in builder
// order.  It reuses an authorization signed by PublishBuilderPreferences, and signs the others
// concurrently.  It returns an error if any signing fails.
func (s *Service) builderRequestAuths(ctx context.Context,
	account e2wtypes.Account,
	slot phase0.Slot,
	builders []*beaconblockproposer.EPBSBuilder,
) (
	[]*gloas.SignedBuilderRequestAuth,
	error,
) {
	pubkey := util.ValidatorPubkey(account)
	auths := make([]*gloas.SignedBuilderRequestAuth, len(builders))
	s.builderPreferencesMu.Lock()
	for i, builder := range builders {
		if preference, exists := s.builderPreferences[newBuilderPreferenceKey(slot, pubkey, builder)]; exists {
			auths[i] = preference.auth
		}
	}
	s.builderPreferencesMu.Unlock()

	// The first failure cancels the other signings, as the caller then needs none of them.
	// No concurrency cap: the config allows at most 64 builders.
	group, ctx := errgroup.WithContext(ctx)
	for i, builder := range builders {
		if auths[i] != nil {
			continue
		}
		group.Go(func() error {
			auth := &gloas.BuilderRequestAuth{
				Data: append([]byte(nil), builder.AuthData...),
				Slot: slot,
			}
			signature, err := s.builderRequestAuthSigner.SignBuilderRequestAuth(ctx, account, auth)
			if err != nil {
				return err
			}
			auths[i] = &gloas.SignedBuilderRequestAuth{Message: auth, Signature: signature}

			return nil
		})
	}
	if err := group.Wait(); err != nil {
		return nil, err
	}

	return auths, nil
}
