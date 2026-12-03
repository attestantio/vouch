dev:
  - update go-eth2-client to v0.30.4; gloas ePBS proposal selection still treats a proposal with an unknown execution value as unranked, now that go-eth2-client counts an unknown value as zero in Value()
  - wait from the gloas attestation deadline on gloas slots in static-delay multi-instance, rather than from the pre-gloas one; align the pre-gloas deadline with the controller, including controller.max-attestation-delay, and refuse to start when gloas is scheduled and SLOT_DURATION_MS differs from SECONDS_PER_SLOT
  - refuse to start static-delay multi-instance when the attestation deadline plus multiinstance.static-delay.attester-delay reaches the end of the slot, where a takeover attestation would always be late
  - update golang.org/x/net to v0.62.0 to pick up the golang.org/x/net/html denial-of-service fix (CVE-2026-78661)
  - build with Go 1.26.11 to pick up the net/http denial-of-service fix (CVE-2026-97054)
  - static-delay multi-instance re-checks before every duty instead of staying active after a takeover, so it stands down again once the primary recovers; attesting no longer activates proposing, and the active-state metrics follow each decision; a failed duty no longer sets vouch_multiinstance_active to 0 or counts as result inactive in vouch_multiinstance_checks_total, and startup no longer counts as a check
  - static-delay multi-instance proposes only when the beacon block header lookup reports no block at the slot, and stands down instead when the lookup fails, counting it as result unknown in vouch_multiinstance_checks_total; with the default first strategy at least one beacon node must report no block and every other node must report no block or be unavailable (refusing the connection, unreachable or unresolvable, or marked inactive and either failing its health check again within the lookup or with another health check still running; a host that drops packets reaches that state once a health check times out, up to eth2client.timeout plus 30 seconds after it stops answering, and, rarely, a healthy node can too, which lets one node's report of no block decide alone and leaves a duplicate to Dirk's slashing protection), so an error or timeout from any other node stands down; a takeover proposal is logged at info with the lookup error, which with the first strategy names the nodes that reported no block and any that abstained
  - the first beaconblockheader strategy returns as soon as every beacon node has answered, rather than waiting for its timeout when none has the header; its timeout error now includes the errors from beacon nodes that answered, and a response without a header counts as a failed client call

1.14.0-alpha.2:
  - update golang.org/x/net to v0.60.0 and build the Docker image with Go 1.26.10 to pick up HTTP/2, Range header and TLS denial-of-service fixes and a crypto/x509 fix; building now requires Go 1.26
  - update go-eth2-client to v0.30.2
  - deprecate controller.max-attestation-delay, controller.attestation-aggregation-delay, controller.max-sync-committee-message-delay and controller.sync-committee-aggregation-delay; they now apply to pre-gloas slots only, gloas slots always use the spec-derived deadlines with no way to set an earlier one, and each one set to a non-zero value logs a warning at startup
  - refuse to start unless each of those four options is 0 or a positive duration with a unit that is less than the slot duration, such as 2s; viper previously read "abc" as 0, 4 as 4ns, and accepted negative durations and durations past the end of the slot
  - add builderconfig.fallback-min-bid and builderconfig.fallback-builder-boost-factor, fallback gloas ePBS P2P values used when the execution configuration does not supply them, including with no configuration URL, no configuration loaded yet, or a version 1 configuration
  - refuse to start when builderconfig.fallback-min-bid or builderconfig.fallback-builder-boost-factor is not a non-negative integer, instead of silently using 0
  - name the key and the bad value when blockrelay.fallback-gas-limit is not a non-negative integer
  - min_value no longer sets the gloas ePBS min_bid; a configuration with min_value but no ePBS min_bid logs a warning naming epbs_builder_config.min_bid once rather than on every fetch
  - direct-builder entries may omit min_bid and builder_boost_factor, inheriting the P2P values resolved for the proposer being served
  - add gloas self-build beacon block proposal path: request an ePBS proposal with its payload, sign the beacon block and matching execution payload envelope, then publish the block followed by its envelope
  - refuse a self-build gloas proposal whose execution payload pays no fee recipient, before its envelope is signed
  - extend the first and best beaconblockproposal strategies for ePBS proposals, rejecting malformed or payload-excluded responses when payload inclusion was requested
  - route the simple beaconblockproposal style through the first strategy; beacon node clients that do not support ePBS proposals now fail at startup
  - skip the relay auction under gloas and warn operators that their relay settings are ignored
  - add eth2client.custom-spec-support to enable dynamic SSZ encoding and decoding for beacon nodes using a non-mainnet preset
  - cache the hard fork schedule in chaintime; known-fork lookups are allocation-free and unknown forks trigger a coalesced refresh
  - do not update execution chain head state from gloas blocks, as an execution payload bid carries no execution block number
  - report "builder" as a beacon block proposal source method
  - preserve the beacon node's gloas payload vote in both the attestation signing root and the submitted attestation, rejecting an invalid vote before signing
  - convert gloas aggregate attestations and signed aggregate-and-proof containers for aggregation and submission, rejecting a missing gloas arm before signing
  - derive the four controller duty deadlines from the chain specification, choosing the pre-gloas or gloas deadline per duty from that duty's slot and retaining the legacy timing for pre-gloas networks
  - default controller.max-attestation-delay, controller.attestation-aggregation-delay, controller.max-sync-committee-message-delay and controller.sync-committee-aggregation-delay to 0; the hardcoded defaults made the spec-derived deadlines unreachable
  - add the payload timeliness committee duty: fetch PTC duties for the epoch, group each slot's validators into one job scheduled inside the gloas payload timing window, and vote on whether the slot's execution payload was revealed on time
  - submit versioned payload attestations through the immediate, multinode and null submitters, batching signatures for validators that share a slot
  - cast the payload timeliness vote on the first execution_payload_available event from the payload attestation data beacon nodes, keeping the payload attestation deadline as the fallback, and drop the 250ms delay after that deadline
  - retry unavailable payload attestation data every 50ms for up to 500ms before giving up on the vote
  - retry the payload timeliness vote at the attestation deadline when an early, event-triggered attempt fails before signing, such as when the payload attestation data beacon nodes disagree
  - log and count a payload timeliness vote failure before signing only on the deadline attempt, and trace every payload attestation data request and attempt with its error
  - report missing payload attestation data from the first and majority strategies when a beacon node has no data yet, including below the majority threshold and when the strategy times out, so the payload attester retries it
  - obtain payload attestation data from a dedicated multiclient (the 'simple' style), configurable with strategies.payloadattestationdata.beacon-node-addresses
  - add first and majority payloadattestationdata strategies, selected with strategies.payloadattestationdata.style; the majority strategy breaks a tie in favour of the payload-present vote, rejects responses that disagree on the beacon block root, and proceeds with the responses received when the timeout fires rather than discarding them
  - default strategies.payloadattestationdata.timeout to 1s, tighter than the global timeout because payload attestation data is due 75% of the way through the slot; the per-style timeouts and beacon-node-addresses inherit from it
  - resolve Gloas P2P and direct-builder policy from version 2 execution configuration, sign slot-bound direct-builder authorization, and send the same non-nil BuilderConfig to each beacon node's auction
  - accept the beacon node's gloas auction result: sign and publish only the block for a builder-backed result, and continue to publish the execution payload envelope for a self-built one
  - log value_known on a gloas proposal selection, so a best selection made when no valid ePBS response reported a value is visible
  - add gloas proposal observability: per-provider and final selection logs, correlated request, provider, selection and publication spans, client and client_version fields from a node version query at startup, and the vouch_beaconblockproposal_process_gloas_selections_total metric
  - add the vouch_proposerpreferences_provider_events_total metric, and count proposer preferences signing refused for an unavailable domain as domain_unavailable rather than sign_failed
  - replace configured beacon node endpoints in log output, gloas proposal spans and first strategy errors with their beacon-N position; client and strategy operation metrics keep the endpoint label
  - update go-eth2-client to a gloas pseudo-version
  - satisfy the attgo struct field order and comment capitalisation rules across services and strategies
  - update golang.org/x/net to v0.60.0 and build the Docker image with Go 1.26.9 to pick up HTTP/2, Range header and TLS denial-of-service fixes; building now requires Go 1.26

1.13.1:
  - initialise sync committee verification metrics to 0
  - use dynssz v1.3.2 and corresponding lib updates
  - add lock around sync committee messenger slot data map access

1.13.0:
  - add combinedmajority attestationdata strategy
  - update go-eth2-wallet-dirk to v1.6.0
  - update go-eth2-client to v0.28.0
  - update go version to 1.25.5
  - cancel open http requests when strategies.builderbid.best.timeout is reached
  - fix sync committee signing when a validator occupies multiple positions
  - use block headers as primary fetch in cache handleHead; full blocks are best-effort
  - migrate Dirk and tracing TLS certificate loading to go-certmanager
  - remove dead priorBlocksVotes cache from beaconblockproposal/best strategy
  - downgrade warn level log messages to debug for timeouts and provider failures on first strategies

1.12.1:
  - update majordomo to v1.1.2

1.12.0:
  - import fulu container specs from go-eth2-client
  - import fulu block handling from go-builder-client and go-block-relay
  - add handling for fulu versioned containers
  - import increase in max blobs from go-eth2-client
  - add handling for correct data version on fulu attestations

1.11.1:
  - ensure builderclient timeout defaults are set once on startup

1.11.0:
  - add initial multi instance implementation
  - import latest go-eth2-client for complex Spec types
  - add service-specific timeout configs for builderclient interactions
  - add 'attester.grace' grace period to attester service
  - enable 'latest' beacon block root strategy
  - add combined attestation pool strategy
  - use strategy fetchers for data where appropriate

1.10.3:
  - import latest go-builder-client for copying execution requests on unblinding

1.10.2:
  - import latest go-builder-client for sending consensus version headers to proposal unblinder

1.10.1:
  - set block gas limit for electra

1.10.0:
  - support Electra
  - use multisign for sync committee messages with enabled accounts
  - use multisign for sync committee selections with enabled accounts
  - use multisign for contributions and proofs with enabled accounts
  - use multisign for signing slot selections with enabled accounts
  - log all obtained attestation data if the majority strategy fails to reach threshold
  - warn if block proposal gas limit is not the expected value
  - default fallback gas limit to 36mm in line with execution clients
  - update go-eth2-client library for electra compatible containers
  - submit electra single attestations
  - fetch and submit electra aggregate and proofs
  - always retrieve attestation data for 0 committee index
  - update go-block-relay and go-builder-client for electra compatible containers
  - fix erroneous block gas limit warning when proposing

1.9.2:
  - update go-eth2-wallet-dirk to enable mixed signing thresholds for multisign
  - fix issue with execution config gas_limit not being used

1.9.1:
  - ensure that secondary validator registrations take place for all accounts
  - reduce the log level of successful sync committee duties
  - standardise provider address format across client and strategy operations

1.9.0:
  - allow Vouch to start with some consensus nodes unavailable
  - allow Vouch to act as an MEV-boost client for non-Vouch validators
  - reduce memory usage when obtaining Dirk accounts
  - reduce memory usage when generating beacon committee subscriptions
  - reduce time spent verifying account names in the common case
  - add 'deadline' builder bid strategy
  - increase proposal performance with new validator REST APIs
  - add builder configurations to allow more control over selection of bids
  - add "controller.fast-track" flag to control when attestation and sync committee processes start
  - fix FromAsCasing warning in Docker image building
  - change default timestamp in logs to millisecond-precision
  - allow custom timestamp formatting in logs
  - ensure that attestations complete on Vouch's first ever epoch
  - add proposal value and blinded status to trace
  - add beaconblockproposer.builder-boost-factor
  - add reduced memory mode for memory-constrained systems
  - update internal active validators count when Dirk not available at start
  - warn when graffiti is not as expected, rather than refuse to use the proposal
  - provide fallback location for dynamic graffiti
  - relax proposal checks to enable DVT proposals
  - add 'failed' dimension for root to slot lookup metrics
  - add sync committee verification metrics to highlight when we were and were not included in a SyncAggregate
  - add config setting to enable the above metrics
  - alter logic for determining sync committee eligible accounts
  - enable first strategies to be defined for beaconblockheader and signedbeaconblock
  - tidy up log entries for sync committee summaries
  - reduce unnecessary log entries from some strategies
  - refactor metrics to be consistent

1.8.2:
  - update go-eth2-client dependency (compatibility with lodestar 1.20.0)
  - use proposer V3 APIs
  - do not error if proposal graffiti has been altered

1.8.1:
  - ensure proposer-config-check command operates correctly
  - avoid crash by suitably locking a controller read/write map

1.8.0:
  - support Deneb
  - reject block proposals with 0 fee recipient
  - ensure all relevant beacon nodes receive proposal preparations
  - ensure relay configuration inherits all configuration values as expected
  - create strategies for builder bid
  - fetch blinded and unblinded proposals in parallel to speed up block production
  - compose multiclients from clients, reducing connections to beacon nodes
  - start validator registrations randomly in middle 80% of each epoch, to avoid overloading relays
  - reduce CPU and memory requirements for refreshing validator information
  - implement exclusion list for builders
  - add option to attempt unblinding of payloads from all contacted relays
  - add "majority" attestation data strategy
  - allow MEV relay re-registration of previously registered data

1.7.6:
  - add User-Agent header to HTTP requests
  - controller only uses beacon nodes that are used for attestation data
  - fix crash if beacon node returns nil block during cache update
  - add score to blinded block proposal trace
  - increase speed of validator registration generation, reduce memory usage
  - add strategies to obtain the beacon block root
  - add bid selection trace attributes to AuctionBlock

1.7.5:
  - add score of block proposals to tracing
  - remove unnecessary trace item when attesting
  - add execution payload metric to beacon block score

1.7.3:
  - do not start account managers unnecessarily
  - fail if multiple account managers are defined

1.7.2:
  - update dependencies
  - provide more detail in logs on block proposal mismatches
  - avoid potential failure when proposing local blocks

1.7.1:
  - provide full information for beacon committee subscriptions
  - verify bid signatures from relays if public key available
  - make execution configuration values hierarchical
  - mark nil responses from beacon nodes as errors rather than dropping silently
  - update tracing implementation to use opentelemetry
  - support version 2 of execution configuration; see docs/execlayer.md for details
  - support Capella
  - update dirk module to reduce number of concurrent connections
  - provide timeout option for remote dirk interactions
  - unblind blocks from all relays that hold the desired payload
  - provide more error information when beacon nodes fail to return expected information
  - reject blinded blocks with incorrect data before scoring
  - update internal cache with events as they arrive for faster block proposal

1.6.3:
  - fix crash attempting to store metrics when prometheus not enabled

1.6.2:
  - fix crash on failure to propose a block
  - log auction results with the `blockrelay.log-results` flag

1.6.1:
  - fix bug where soft timeout message could repeat rapidly
  - clean up control flow and logging for relay situations such as not returning any bid

1.6.0:
  - add block relay module, to handle interactions with MEV relays

1.5.0:
  - add soft timeout to "best" strategies: return half way through the timeout if results have been obtained
  - wait until any attestations for the current slot have completed before shutting down
  - send errors to stderr before logging is ready
  - support Bellatrix
  - add 'fee recipient' service to obtain fee recipients from local or remote source
  - ensure that attestations are created for slot 0
  - poll more frequently for accounts if current set is empty
  - introduce a block root to slot cache to speed up scoring attestations and block proposals
  - provide more useful error messages if Vouch's configuration is unavailable or corrupt
  - add standard CA certificates to docker image
  - add hierarchical configuration of beacon node addresses and other elements; see docs/configuration.md for details

1.4.0:
  - increase accuracy of beacon block proposal scorer by incorporating attestation history
  - multinode submitter returns after first successful submission rather than waiting for all to complete
  - do not send beacon committee subscriptions for current or previous slots on startup

1.3.2:
  - fix crash if beacon block root is returned as nil
  - separate multiclient cache from individual client cache

1.3.1:
  - prepare sync committee duties a few epochs before change of period
  - add `controller.max-proposal-delay` option
  - integrate multi-client consensus client connections.  See configuration documentation for details.

1.3.0:
  - make scheduler channels asynchronous, to avoid potential deadlock
  - add metrics for sync committee operations
  - add `controller.max-attestation-aggregation-delay` option
  - add `controller.sync-committee-message-delay` option
  - add `controller.sync-committee-aggregation-delay` option
  - submit attestations in batches, to speed up initial broadcast
  - add mark metrics, to provide timeliness information for validator operations
  - break down scheduler job start metrics by class
  - add last slot metrics, to track the last slot handled for validator operations
  - remove basic scheduler; advanced scheduler is currently the only supported option

1.2.2:
  - fix crash when no metrics configuration is supplied

1.2.1:
  - make advanced scheduler the default
  - do not process empty sync committee messages
  - avoid deadlock in advanced scheduler

1.2.0:
  - fetch attestation duties for next epoch approximately half way through current epoch
  - remove spurious warning for duplicate submission of sync committee messages
  - decrypt local accounts in parallel to reduce startup time
  - add individual strategy timeouts for finer control of strategies
  - add 'advanced' scheduler, designed to be more robust with higher parallel job load
  - fetch wallet accounts from Dirk in parallel
  - fetch process-concurrency configuration value from most specific point in hierarchy
  - add metrics to track strategy operation results
  - support Altair:
    - support updated `go-eth2-client` for versioned data
    - manage sync committee operations:
      - generate sync committee messages
      - act as sync committee aggregator as required
  - added metrics to track strategy operation results
  - provide release metric in `vouch_release`
  - provide ready metric in `vouch_ready`
  - handle chain reorganisations, updating duties as appropriate
  - add `controller.max_attestation_delay` option
  - introduce aggregate attestation strategy, allowing selection of best or first aggregate attestation from a set
  - add 'epoch_slot' label to 'vouch_block_receipt_delay_seconds' metric

1.0.4:
  - retain existing validator list if an attempted refresh returns no results
  - avoid crash when a Vouch cannot obtain the RANDAO reveal for a block proposal

1.0.3:
  - update go-eth2-client to avoid crash with Lighthouse 1.0.4+
  - metric 'vouch_attestation_process_duration_seconds' now counts multiple attestations correctly
  - re-implement accountmanager metrics

1.0.2:
  - avoid crash in "best" attestationdata strategy

1.0.1:
  - include source and target epochs when scoring attestation data

1.0.0:
  - mainnet-ready
  - introduce attestation data strategy, allowing selection of best or first attestation from a set
  - used updated go-eth2-client to support current beacon node API versions
  - rework controller to schedule jobs in separate functions, allowing future flexibility
  - break accountmanager in to accountmanager, signer and validatorsmanager
    - better for maintainability and additional features
  - provide clearer log messages for submitter
  - upgrade wallet account manager to be able to accept multiple attestations to sign in a single request

0.9.0
  - use go-eth2-client for all beacon node communications
  - beacon block proposal strategy now scales per-node scores based on the distance between the slot and its parent
  - add a default process concurrency for strategies
  - fix race condition in "first" beacon block proposal strategy
  - tidy up trace logging for scheduler

0.6.2
  - do not attempt to aggregate a failed attestation
  - error appropriately when misconfigured
  - avoid crash if accountmanager not configured
  - avoid crash if beacon committee subscription information is not present
  - add measurement of validator status fetching operations
  - increase maximum block receipt delay metric from 4s to 12s
  - add internal ability to list names of all active scheduler jobs
  - ensure duplicated attestations are only counted as 1 in block proposal score
  - ensure genesis attesters are scheduled appropriately
  - do not continue if attempt to acquire a semaphore fails
  - fetch validators without balances, for (much) faster response from Prysm
  - do not fetch validator status twice on startup
  - log module selections when a choice is made

0.6.1
  - update documentation for account managers, explaining the difference between Dirk and wallet
  - add submitter configuration to documentation
  - use latest version of go-eth2-client to enable timeouts
  - if Vouch fails to obtain an updated list of validators continue with what it has
  - block proposal calculation counts slashed indices rather than slashing entries

0.6.0
  - initial release
