# Configuration

Vouch can be configured through environment, command-line or configuration file. In the case of conflicting configuration the order of precedence is:

- command-line; then
- environment; then
- configuration file.

# The configuration file

Vouch's configuration file can be written in JSON or YAML. The file can either be in the user's home directory, in which case it will be called `.vouch.json` (or `.vouch.yml`), or it can be in a directory specified by the command line option `--base-dir` or environment variable `VOUCH_BASE_DIR`, in which case it will be called `vouch.json` (or `vouch.yml`).

A sample configuration file in YAML with is shown below:

```YAML
# log-file is the location for Vouch log output.  If this is not provided logs will be written to the console.
log-file: /home/me/vouch.log
# log-level is the global log level for Vouch logging.
# Overrides can be set at any sub-level, giving fine-grained control over the specific
# information logged.
log-level: 'debug'

logging:
  timestamp:
    # format defines the format of the timestamp in the log.  This can be any valid Go timestamp formatting string,
    # or the special values '', 'UNIXMS', 'UNIXMICRO' or 'UNIXNANO' for Unix timestamps of varying precision.
    format: '2006-01-02T15:04:05.999Z07:00'

# beacon-node-address is the address of the beacon node.  Can be lighthouse, nimbus, prysm or teku.
# Overridden by beacon-node-addresses if present.
beacon-node-address: 'localhost:4000'

# beacon-node-addresses is the list of address of the beacon nodes.  Can be lighthouse, nimbus, prysm or teku.
# If multiple addresses are supplied here it makes Vouch resilient in the situation where a beacon
# node goes offline entirely.  If this occurs to the currently used node then the next in the list will
# be used.  If a beacon node comes back online it is added to the end of the list of potential nodes to
# use.
#
# Note that some beacon nodes have slightly different behavior in their events.  As such, users should
# ensure they are happy with the event output of all beacon nodes in this list.
beacon-node-addresses: ['localhost:4000', 'localhost:5051', 'localhost:5052']

# timeout is the timeout for all validating operations, for example fetching attestation data from beacon nodes.
timeout: '2s'

# reduced-memory-usage can be set on memory-constrained systems to reduce memory usage, at the cost of increased processing time.
reduced-memory-usage: false

eth2client:
  # timeout is the timeout for all operations against beacon nodes that are not related to a specific validating
  # operation, for example fetching the current list of active validators.  These operations are not time-sensitive,
  # and can contain large amounts of information, hence the longer timeout.
  timeout: '2m'
  # custom-spec-support enables dynamic SSZ encoding and decoding for beacon nodes that use a non-mainnet preset.
  # It is slower than the generated mainnet path, so enable it only when the network requires it.
  custom-spec-support: false
  #
  # allow-delayed-start allows Vouch to start if some of the consensus nodes are unavailable.
  # Note that this can result in Vouch being active without being able to validate, however, if strategies use
  # a subset of beacon nodes that are all unavailable.
  allow-delayed-start: true

# metrics is the module that logs metrics, in this case using prometheus.
metrics:
  prometheus:
    # log-level is the log level for this module, over-riding the global level.
    log-level: 'warn'
    # listen-address is the address on which prometheus listens for metrics requests.
    listen-address: '0.0.0.0:8081'

# graffiti provides graffiti data.  Full details are in the separate document.
graffiti:
  static:
    value: 'My graffiti'

# controller controls when validating actions take place.
controller:
  fast-track:
    # If attestations is true then Vouch will attest as soon as it receives notification that the head block has been updated
    # for the duties' slot.  Otherwise it will wait until 4 seconds into the slot before attesting.
    attestations: true
    # If sync-committees is true then Vouch will generate sync committee messages as soon as it receives notification that
    # the head block has been updated for the duties' slot.  Otherwise it will wait until 4 seconds into the slot before
    # generating sync committee messages.
    sync-committees: true
    # grace is the delay between receiving the notification of the head block and starting the fast track process.  This allows
    # the rest of the network to settle if we saw the head block early.
    grace: '500ms'
  # This flag enables verification of sync committee messages included in SyncAggregate. Exposes information via metrics and logs,
  # defaults to false as this requires some extra processing to calculate the required metrics.
  verify-sync-committee-inclusion: false

# beaconblockproposer provides control of the beacon block proposal process.
beaconblockproposer:
  # If unblind-from-all-relays is true then Vouch will use all relays that it asked for blocks to unblind the
  # selected bid.  This can potentially increase the reliability of obtaining an unblinded block, but will increment
  # failures in the eth_builder_client_operations_total metric for the relays that do not know of the bid.
  unblind-from-all-relays: false
  # builder-boost-factor provides relative weightings between locally-produced and relay-supplied execution payloads.
  # See https://ethereum.github.io/beacon-APIs/#/ValidatorRequiredApi/produceBlockV3 for full details, but some sample
  # values are:
  # -  50: `builder value` must be more than twice the local value (`local value*(100/50)`) to be used
  # -  91: `builder value` must be more than ~10% higher than the local value (`local value*(100/91)`) to be used
  # - 100: `builder value` must be more than the local value (`local value*(100/100)`) to be used
  # This value is not used from Gloas onwards.  Gloas builder policy comes from version 2 execution configuration's
  # epbs_builder_config, with fallbacks in builderconfig; this value is not one of those fallbacks.
  builder-boost-factor: 91

# attester provides control of the attester process.
attester:
  # grace is the amount of time to wait between starting the attestation process and fetching attestation data.  This can be
  # useful when using multiple beacon nodes to give them a chance to be up-to-date with block processing prior to fetching data.
  grace: '0s'

# submitter submits data to beacon nodes.  If not present the nodes in beacon-node-address above will be used.
submitter:
  # style can currently only be 'multinode'
  style: 'multinode'
  aggregateattestation:
    # beacon-node-addresses are the addresses to which to submit aggregate attestations.
    beacon-node-addresses: ['localhost:4000', 'localhost:5051', 'localhost:5052']
  attestation:
    # beacon-node-addresses are the addresses to which to submit attestations.
    beacon-node-addresses: ['localhost:4000', 'localhost:5051', 'localhost:5052']
  beaconcommitteesubscription:
    # beacon-node-addresses are the addresses to which to submit beacon committee subscriptions.
    beacon-node-addresses: ['localhost:4000', 'localhost:5051', 'localhost:5052']
  proposal:
    # beacon-node-addresses are the addresses to which to submit beacon block proposals.  When a
    # builder wins a Gloas proposal through the Builder API, each of these nodes receives the
    # builder's URL in the Eth-Builder-Url header, including any credentials in it, so it can
    # forward the signed block to the builder.  The returned URL must be an absolute http(s) URL of
    # at most 2048 bytes of printable ASCII without spaces, or no URL is sent, even when it equals a
    # URL Vouch requested bids from.  When it equals a requested URL, Vouch sends it.  Otherwise
    # Vouch sends the requested URL when exactly one distinct requested URL that passes the same
    # check matches after normalising, and the returned URL if not.
    beacon-node-addresses: ['localhost:4000', 'localhost:5051', 'localhost:5052']
  proposalpreparation:
    # beacon-node-addresses are the addresses to which to submit beacon proposal preparations.
    beacon-node-addresses: ['localhost:4000', 'localhost:5051', 'localhost:5052']
  synccommitteecontribution:
    # beacon-node-addresses are the addresses to which to submit beacon sync committee contributions.
    beacon-node-addresses: ['localhost:4000', 'localhost:5051', 'localhost:5052']
  synccommitteemessage:
    # beacon-node-addresses are the addresses to which to submit beacon sync committee messages.
    beacon-node-addresses: ['localhost:4000', 'localhost:5051', 'localhost:5052']
  synccommitteesubscription:
    # beacon-node-addresses are the addresses to which to submit beacon sync committee subscriptions.
    beacon-node-addresses: ['localhost:4000', 'localhost:5051', 'localhost:5052']

# strategies provide advanced strategies for dealing with multiple beacon nodes
strategies:
  # The attestationdata strategy obtains attestation data from multiple sources.
  attestationdata:
    # style can be 'best', which obtains attestation data from all nodes and selects the best, 'first', which uses the first returned,
    # 'majority', which obtains attestation data from all nodes and selects the most common, 'combinedmajority', which obtains attestation
    # data from all nodes and groups data by source/target/slot, and then selects the best head within the winning group,
    # or 'simple', which uses a single multiclient.  If not specified, defaults to 'simple'.
    # All styles respect the beacon-node-addresses configuration below, falling back to the top-level beacon-node-addresses
    # if not set.
    style: 'best'
    # beacon-node-addresses are the addresses from which to receive attestation data.
    beacon-node-addresses: ['localhost:4000', 'localhost:5051', 'localhost:5052']
    majority:
      # threshold is the minimum number of beacon nodes that have to provide the same attestation data for Vouch with the 'majority'
      # strategy to use it.  It does not apply to the 'combinedmajority' strategy, which has its own threshold below.
      # If not set, defaults to 0.  A threshold of 0 or 1 enforces no minimum, as the most common attestation data is used however few
      # nodes provide it, and with more than one beacon node Vouch logs a warning at startup.
      # A threshold above a strict majority of the beacon nodes, for example 3 with 3 beacon nodes, makes Vouch wait for that many nodes
      # to agree, up to the timeout, and fail the request if they do not.  It cannot be higher than the number of beacon nodes.
      # With two beacon nodes a threshold of 2 fails the request whenever one node is down or the two disagree.
      # A value that is set but is not a non-negative integer stops Vouch from starting.  An empty value counts as not set.
      threshold: 2
    combinedmajority:
      # threshold is the minimum number of beacon nodes that have to provide attestation data with the same source, target and slot
      # for Vouch with the 'combinedmajority' strategy to use it.  It does not read the 'majority' threshold.
      # It counts nodes that agree on source, target and slot, not on the full attestation data: the head that Vouch attests to is the
      # best head within that group, and can be provided by fewer nodes than the threshold.
      # If not set, defaults to 0.  A threshold of 0 or 1 enforces no minimum, as the largest group is used however few nodes provide it,
      # and with more than one beacon node Vouch logs a warning at startup.
      # A threshold above a strict majority of the beacon nodes, for example 3 with 3 beacon nodes, makes Vouch wait for that many nodes
      # to agree, up to the timeout, and fail the request if they do not.  It cannot be higher than the number of beacon nodes.
      # With two beacon nodes a threshold of 2 fails the request whenever one node is down or the two disagree.
      # A value that is set but is not a non-negative integer stops Vouch from starting.  An empty value counts as not set.
      threshold: 2
  # The aggregateattestation strategy obtains aggregate attestations from multiple sources.
  # Note that the list of nodes here must be a subset of those in the attestationdata strategy.  If not, the nodes will not have
  # been gathering the attestations to aggregate and will error when the aggregate request is made.
  aggregateattestation:
    # style can be 'best', which obtains aggregates from all nodes and selects the best, 'first', which uses the first returned,
    # or 'simple', which uses a single multiclient.  If not specified, defaults to 'simple'.
    # All styles respect the beacon-node-addresses configuration below, falling back to the top-level beacon-node-addresses
    # if not set.
    style: 'best'
    # beacon-node-addresses are the addresses from which to receive aggregate attestations.
    beacon-node-addresses: ['localhost:4000', 'localhost:5051', 'localhost:5052']
  # The beaconblockproposal strategy obtains beacon block proposals from beacon nodes.
  beaconblockproposal:
    # style can be 'best', which obtains blocks from all nodes and selects the best, 'first', which uses the first returned,
    # or 'simple', which uses a single multiclient.  If not specified, defaults to 'simple'.
    # All styles respect the beacon-node-addresses configuration below, falling back to the top-level beacon-node-addresses
    # if not set.
    style: 'best'
    # beacon-node-addresses are the addresses from which to receive beacon block proposals.
    beacon-node-addresses: ['localhost:4000', 'localhost:5051', 'localhost:5052']
    # timeout defines the maximum amount of time the strategy will wait for a response.  As soon as a response from all beacon
    # nodes has been obtained,the strategy will return with the best.  Half-way through the timeout period, Vouch will check to see
    # if there have been any responses from the beacon nodes, and if so will return with the best.
    # This allows Vouch to remain responsive in the situation where some beacon nodes are significantly slower than others, for
    # example if one is remote.
    timeout: '2s'
  # The beaconblockheader strategy obtains the beacon block headers from multiple beacon nodes.
  beaconblockheader:
    # style can be 'first'. If not defined, 'first' style will be used.
    # If set to any other value Vouch will default to using the multiclient.
    style: 'first'
    first:
      # beacon-node-addresses are the addresses from which to receive beacon block headers.
      beacon-node-addresses: ['localhost:4000', 'localhost:5051', 'localhost:5052']
      # timeout defines the maximum amount of time the strategy will wait for a response.  Different strategies may return earlier
      # if they have obtained enough information from their beacon node(s).
      timeout: '2s'
  # The beaconblockroot strategy obtains the beacon block root from multiple beacon nodes.
  beaconblockroot:
    # style can be 'first', which uses the first returned, 'latest', which uses the latest returned, 'majority', which uses
    # the one returned by most nodes (taking the latest in case of a tie), or 'simple', which uses a single multiclient.
    # If not specified, defaults to 'simple'.
    # All styles respect the beacon-node-addresses configuration below, falling back to the top-level beacon-node-addresses
    # if not set.
    style: 'latest'
    # beacon-node-addresses are the addresses from which to receive beacon block roots.
    beacon-node-addresses: ['localhost:4000', 'localhost:5051', 'localhost:5052']
    # timeout defines the maximum amount of time the strategy will wait for a response.  Different strategies may return earlier
    # if they have obtained enough information from their beacon node(s).
    timeout: '2s'
  builderbid:
    # style can be 'best', which uses the best bid returned from a single request to each of the configured relays, or 'deadline',
    # which repeatedly queries the configured relays until the deadline is reached.
    style: 'best'
    best:
      # timeout defines the maximum amount of time that Vouch will wait for relays to respond.
      timeout: '2s'
    deadline:
      # deadline defines the maximum amount of time that Vouch will query relays before stopping.
      deadline: '1s'
      # bid-gap is the gap between receiving a response from a relay and querying it again.
      bid-gap: '100ms'
  # The payloadattestationdata strategy obtains payload attestation data for payload timeliness committee duties.
  payloadattestationdata:
    # style can be 'simple', 'first', or 'majority'. Unknown or absent values use 'simple'.
    style: 'simple'
    # beacon-node-addresses are the addresses from which to receive payload attestation data, falling back to the
    # top-level beacon-node-addresses if not set.
    beacon-node-addresses: ['localhost:4000', 'localhost:5051', 'localhost:5052']
    first:
      # beacon-node-addresses and timeout fall back to payloadattestationdata and then the top-level setting.
      beacon-node-addresses: ['localhost:4000', 'localhost:5051', 'localhost:5052']
      timeout: '1s'
    majority:
      # beacon-node-addresses and timeout fall back to payloadattestationdata and then the top-level setting.
      beacon-node-addresses: ['localhost:4000', 'localhost:5051', 'localhost:5052']
      timeout: '1s'
      # threshold is the minimum number of matching valid responses. 0 is valid.
      # At the timeout the strategy proceeds with the responses it has received.
      threshold: 0
  # The signedbeaconblock strategy obtains the signed beacon blocks from multiple beacon nodes.
  signedbeaconblock:
    # style can be 'first'. If not defined, the 'first' style will be used.
    # If set to any other value Vouch will default to using the multiclient.
    style: 'first'
    first:
      # beacon-node-addresses are the addresses from which to receive signed beacon blocks.
      beacon-node-addresses: ['localhost:4000', 'localhost:5051', 'localhost:5052']
      # timeout defines the maximum amount of time the strategy will wait for a response.  Different strategies may return earlier
      # if they have obtained enough information from their beacon node(s).
      timeout: '2s'
  # The synccommitteecontribution strategy obtains sync committee contributions from multiple sources.
  synccommitteecontribution:
    # style can be 'best', which obtains contributions from all nodes and selects the best, 'first', which uses the first returned,
    # or 'simple', which uses a single multiclient.  If not specified, defaults to 'simple'.
    # All styles respect the beacon-node-addresses configuration below, falling back to the top-level beacon-node-addresses
    # if not set.
    style: 'best'
    # beacon-node-addresses are the addresses from which to receive sync committee contributions.
    beacon-node-addresses: ['localhost:4000', 'localhost:5051', 'localhost:5052']

# blockrelay provides information about working with local execution clients and remote relays for block proposals.
# It applies until the Gloas fork.  A Vouch that starts at or after the Gloas fork epoch does not start the block relay,
# and a Vouch that is running when the fork passes stops fetching this configuration and submitting validator
# registrations at the fork epoch.  From Gloas the execution configuration comes from builderconfig, below.
blockrelay:
  # config is a URL that contains the configuration file for carrying out auctions.  Each validator can have a different
  # set of relays, a different fee recipient, and a different gas limit if required.  Details about the format of this file
  # can be found in the "Execution configuration" document.
  config:
    url: 'file:///home/vouch/config.json'
  # fallback-fee-recipient is used for validators that do not have a value provided by the configuration above.
  # It is required, unless Vouch starts at or after the Gloas fork epoch.
  fallback-fee-recipient: '0x0000000000000000000000000000000000000001'
  # fallback-gas-limit is used for validators that do not have a value provided by the configuration above.
  # Defaults to 60000000.
  fallback-gas-limit: 60000000
  # If log-results is true then the results of each block auction will be written to the logs.  Output will include each
  # participating relay, the bid provided, and if the bid was selected for use by Vouch.
  log-results: true
  # builder-configs contain specific configurations for different builders, with each builder defined by its public key.
  # They apply only to pre-Gloas relay auctions and have no effect from Gloas onwards.  They are unrelated to the
  # top-level builderconfig key, which holds the Gloas execution configuration.
  # The base score for each bid is the value to the proposer, in wei.  The final score is calculated by adding
  # the 'offset' value for the specific builder, and then multiplying by the percentage of 'factor' value. For example,
  # if the base value is 1000, the offset is 10 and the factor is 110 then the final score is (1000+10)*110/100 = 1111.  If the
  # offset is not configured it defaults to 0; if the factor is not configured it defaults to 100.  The category is used
  # for differentiation of bids in metrics.
  builder-configs:
    '0xaaaa...':
      category: 'privileged'
      # With factor of 1000000000 bids from this builder are pretty much guaranteed to be included above bids from other builders.
      factor: 1000000000
    '0xbbbb...':
      category: 'excluded'
      # With a factor of 0 bids from this builder will be ignored.
      factor: 0

# builderconfig provides the execution configuration from the Gloas fork: where to fetch it, and fallback values for
# validators that do not have them in it.  It applies to every Gloas proposal, including those built by the local execution
# client.  Despite the similar name it is unrelated to blockrelay.builder-configs, which scores relay bids by builder public key
# before Gloas only.  Neither key reads the other.
# fallback-fee-recipient and log-results take the value of the same key under blockrelay when they are not set here, and the
# config keys take those of blockrelay.config as a block when none of them is set here, so a configuration that only has
# blockrelay keys works unchanged.  The numeric fallback keys have defaults of
# their own, and the timeout has none.  An empty value is a value: it does not take the blockrelay one.
# Vouch learns whether the chain schedules Gloas when it starts, so restart it before the fork, once all its beacon nodes agree
# on the schedule.
builderconfig:
  # config says where the execution configuration for Gloas is.  If none of its keys is set, all of blockrelay.config is used;
  # if any is set, only those set here are used, never a mix with blockrelay.config, and url must be one of them.
  # An empty URL means that there is no configuration to fetch, and only the fallback values apply.
  config:
    url: 'file:///home/vouch/gloas-config.json'
    # client-cert and client-key are a pair: set both or neither.
    client-cert: 'file:///home/vouch/certs/my-client.crt'
    client-key: 'file:///home/vouch/certs/my-client.key'
    # Vouch reads ca-cert only when it also reads a client certificate, so it has no effect without a client certificate
    # and key.
    ca-cert: 'file:///home/vouch/certs/ca.crt'
  # timeout is one deadline for all the requests of a fetch of the execution configuration, including the first fetch that
  # Vouch makes and waits for at startup.  It has no default: if it is not set a fetch has no deadline, and the top-level
  # timeout is not used.  A timeout with nothing after it, or set to null, counts as not set.  If it is set it must be a positive
  # duration with a unit, such as '5s', and Vouch refuses to start if it is not.
  # A request that is still waiting at the deadline fails like any other: the first fetch then leaves only the fallback values,
  # and a later one keeps the configuration that was fetched before.
  # The deadline bounds a request only where majordomo, which makes the requests, honours the context of the request.  It does
  # not bound the read of a client certificate from an http:// or https:// location, any read from asm:// or file://, or the
  # lookup of the validating accounts before the first request, so these can hold the first fetch, and Vouch at startup, or a
  # refresh, for as long as they take.  The "Execution configuration" document has the detail.
  timeout: '5s'
  # fallback-fee-recipient is used for validators that do not have a value provided by the configuration above.
  # It is required when the chain schedules Gloas.  If it is not set, blockrelay.fallback-fee-recipient is used.
  # If it differs from the blockrelay one, a block with a locally built payload in the first Gloas slot may still pay the
  # blockrelay fee recipient; the "Execution configuration" document says how to avoid that.
  fallback-fee-recipient: '0x0000000000000000000000000000000000000001'
  # fallback-gas-limit is used for validators that do not have a value provided by the configuration above.
  # Defaults to 200000000, and never takes the value of blockrelay.fallback-gas-limit.
  fallback-gas-limit: 200000000
  # fallback-min-bid is the minimum P2P bid, in Gwei.  Defaults to 0.
  fallback-min-bid: 0
  # fallback-builder-boost-factor is the builder boost factor percentage.  Defaults to 100; 0 prefers the local build.
  # beaconblockproposer.builder-boost-factor is not used from Gloas onwards and is not a fallback for this value.
  fallback-builder-boost-factor: 100
  # log-results is read from blockrelay.log-results if it is not set here.  It has no effect yet.
  log-results: true

# builderclient provides timeout configuration for builder/relay communication.
# Vouch communicates with MEV-boost relays for validator registration, bid fetching, and block unblinding.
# Different operations have different performance characteristics and may benefit from different timeout values.
builderclient:
  # Global timeout for all builderclient operations. Falls back to the global 'timeout' value (2s) if not set.
  timeout: '2s'

  # Validator registration timeout
  submitvalidatorregistrations:
    timeout: '10s'

  # Builder bid strategy timeout
  # The 'strategies' section is needed because builder bid operations are part of Vouch's strategies module
  strategies:
    builderbid:
      timeout: '5s'

  # Block relay timeout for unblinding operations
  blockrelay:
    timeout: '5s'

# multiinstance allows multiple instances of Vouch to run simultaneously, with the inactive Vouch instances taking over if they
# fail to see expected attestations or proposals within the given time period.
multiinstance:
  # style can be 'static-delay' or 'always'.  'always' means that the instance will carry out its duties regardless of which other
  # instances may active.  'static-delay' means that the instance will wait for an amount of time if inactive before becoming
  # active.  Note that for the 'static-delay' style to operate the beacon node(s) to which Vouch connects must be running with the
  # 'subscribe all subnets' option enabled.  This is because this style looks at the attestation data to see if other instance(s)
  # of Vouch are active.  However, Vouch cannot detect if the beacon nodes are configured correctly so it is up to the user to
  # carry out this work themselves.  When the Gloas fork is scheduled, the 'static-delay' style also checks that the beacon node's
  # SLOT_DURATION_MS and SECONDS_PER_SLOT give the same slot length, and refuses to start if they do not.  Public networks always
  # serve matching values, so this only happens with a misconfigured beacon node; correct its network configuration and restart.
  style: 'always'
  static-delay:
    # attester-delay is the time for inactive Vouch instances to wait to see expected attestations prior to becoming active
    # themselves.  The higher this value is, the more likely it is that an inactive Vouch will miss a slot's worth of attestations
    # before becoming active.  The lower this value is, the more likely it is that multiple Vouch instances will consider
    # themselves as all active and potentially cause attestation failures.  If either of these situations is seen commonly then the
    # value below may need to be changed accordingly.  This delay starts when the attestation job runs or at the spec-derived
    # attestation deadline, whichever is later.  The deadline is a third of the slot before Gloas and ATTESTATION_DUE_BPS_GLOAS
    # from Gloas, with a quarter-slot fallback.  controller.max-attestation-delay does not override this deadline.
    # Vouch refuses to start if this delay plus the spec-derived deadline for a current or scheduled fork reaches the end of the slot.
    attester-delay: '1s'
    # proposer-delay is the time for inactive Vouch instances to wait to see expected proposals prior to becoming active themselves.
    # The same caveats apply to this value as to the attester delay, however in general it is very unlikely that a Vouch instance
    # will become inactive around a proposal, given the relative frequency of proposals and attestations.
    proposer-delay: '2s'

# tracing sends OTLP trace data to the supplied endpoint.
tracing:
  # Address is the host and port of an OTLP trace receiver.
  address: 'server:4317'
  # If the endpoint is secure you will need to supply a client certificate and key, and optionally a CA certificate if your client
  # certificate is issued by a private certificate authority.
  client-cert: 'file:///home/vouch/certs/server.crt'
  client-key: 'file:///home/vouch/certs/server.key'
  ca-cert: 'file:///home/vouch/certs/ca.crt'
  # Vouch loads these credentials using the go-certmanager library.
```

## Hierarchical configuration.

A number of items in the configuration are hierarchical. If not stated explicitly at a point in the configuration file, Vouch will move up the levels of configuration to attempt to find the relevant information. For example, when searching for the value `submitter.attestation.multinode.beacon-node-addresses` the following points in the configuration will be checked:

- `submitter.attestation.multinode.beacon-node-addresses`
- `submitter.attestation.beacon-node-addresses`
- `submitter.beacon-node-addresses`
- `beacon-node-addresses`

Vouch will use the first value obtained. Continuing the example, if a configuration file is set up as follows:

```YAML
beacon-node-addresses: [ 'localhost:4000', 'localhost:5051' ]
strategies:
  beacon-node-address: [ 'localhost:5051' ]
  beaconblockproposal:
    style: 'best'
    beacon-node-addresses: [ 'localhost:4000' ]
submitter:
  style: 'multinode'
  proposal:
    multinode:
      beacon-node-addresses: ['localhost:4000', 'localhost:9000']
```

Then the configuration will resolve as follows:

- `beacon-node-addresses` resolves to `['localhost:4000', 'localhost:5051']` with a direct match
- `strategies.attestationdata.best.beacon-node-addresses` resolves `['localhost:5051']` at `strategies.beacon-node-addresses`
- `strategies.beaconblockproposal.best.beacon-node-addresses` resolves `['localhost:4000']` at `strategies.beacon-node-addresses`
- `submitter.proposal.multinode.beacon-node-addresses` resolves `['localhost:4000', 'localhost:9000']` with a direct match
- `submitter.attestation.multinode.beacon-node-addresses` resolves `['localhost:4000', 'localhost:5051']` at `beacon-node-addresses`

Hierarchical configuration provides a simple way of setting defaults and overrides, and is available for `beacon-node-addresses`, `log-level`, `timeout` and `process-concurrency` configuration values.

### Builder client timeout hierarchy

The `builderclient` timeout configuration follows the same hierarchical pattern. For example, when searching for the timeout value for `builderclient.strategies.builderbid.relay1.flashbots.net`, the following points will be checked:

- `builderclient.strategies.builderbid.relay1.flashbots.net.timeout`
- `builderclient.strategies.builderbid.timeout`
- `builderclient.timeout`
- `timeout`

If none of these are explicitly configured, service-specific defaults are applied:

- `blockrelay`: 5s default
- `submitvalidatorregistrations`: 10s default
- `strategies.builderbid`: 5s default

## Logging

Vouch has a modular logging system that allows different modules to log at different levels. The available log levels are:

- **Fatal**: messages that result in Vouch stopping immediately;
- **Error**: messages due to Vouch being unable to fulfil a valid process;
- **Warning**: messages that result in Vouch not completing a process due to transient or user issues;
- **Information**: messages that are part of Vouch's normal startup and shutdown process;
- **Debug**: messages when one of Vouch's processes diverge from normal operations;
- **Trace**: messages that detail the flow of Vouch's normal operations; or
- **None**: no messages are written.

### Global level

The global level is used for all modules that do not have an explicit log level. This can be configured using the command line option `--log-level`, the environment variable `VOUCH_LOG_LEVEL` or the configuration option `log-level`.

### Module levels

Modules levels are used for each module, overriding the global log level. The available modules are:

- **accountmanager** access to validating accounts
- **attestationaggregator** aggregating attestations
- **attester** attesting to blocks
- **beaconcommitteesubscriber** subscribing to beacon committees
- **beaconblockproposer** proposing beacon blocks
- **builderconfig** obtaining the execution configuration that applies from Gloas
- **chaintime** calculations for time on the blockchain (start of slot, first slot in an epoch _etc._)
- **controller** control of which jobs occur when
- **graffiti** provision of graffiti for proposed blocks
- **majordomo** accesss to secrets
- **payloadattester** making payload attestations for payload timeliness committee duties
- **scheduler** starting internal jobs such as proposing a block at the appropriate time
- **signer** carries out signing activities
- **strategies.attestationdata** decisions on how to obtain information from multiple beacon nodes
- **strategies.aggregateattestation** decisions on how to obtain information from multiple beacon nodes
- **strategies.beaconblockproposal** decisions on how to obtain information from multiple beacon nodes
- **strategies.synccommitteecontribution** decisions on how to obtain information from multiple beacon nodes
- **submitter** decisions on how to submit information to multiple beacon nodes
- **validatorsmanager** obtaining validator state from beacon nodes and providing it to other modules

This can be configured using the environment variables `VOUCH_<MODULE>_LOG_LEVEL` or the configuration option `<module>.log-level`. For example, the controller module logging could be configured using the environment variable `VOUCH_CONTROLLER_LOG_LEVEL` or the configuration option `controller.log-level`.

## Advanced options

Advanced options can change the performance of Vouch to be severely detrimental to its operation. It is strongly recommended that these options are not changed unless the user understands completely what they do and their possible performance impact.

The four duty timing options below are deprecated. Each one sets how far into a slot Vouch runs a duty.

### How Vouch derives the duty deadlines

Vouch reads the chain specification from its beacon nodes at startup and derives two sets of deadlines from it, one for slots before the Gloas fork and one for Gloas slots. For each duty it picks the set from the duty's slot: if the slot's epoch is at or after `GLOAS_FORK_EPOCH` it uses the Gloas deadline, otherwise the pre-Gloas one. A Vouch that runs across the fork therefore switches at the first Gloas slot. A chain that does not schedule Gloas always uses the pre-Gloas deadlines.

- Before Gloas, each deadline is a fixed fraction of `SECONDS_PER_SLOT`. These fractions match the spec's `ATTESTATION_DUE_BPS`, `SYNC_MESSAGE_DUE_BPS` (3333) and `AGGREGATE_DUE_BPS`, `CONTRIBUTION_DUE_BPS` (6667). Vouch does not read the served values.
- From Gloas, each deadline is the served `_GLOAS`-suffixed value, in basis points (1/10000) of `SLOT_DURATION_MS`. For example, `ATTESTATION_DUE_BPS_GLOAS` of 2500 on a 12000ms slot gives 3s. If the chain does not serve `SLOT_DURATION_MS`, Vouch uses `SECONDS_PER_SLOT`. If the chain does not serve the key, or serves 0 or more than 10000, Vouch uses the fallback fraction of the slot. The unsuffixed keys carry the pre-Gloas deadlines and are not used for Gloas slots.

| Option | Before Gloas | Gloas key | Gloas fallback | 12-second slot |
|--------|--------------|-----------|----------------|----------------|
| `controller.max-attestation-delay` | 1/3 of the slot | `ATTESTATION_DUE_BPS_GLOAS` | 1/4 of the slot | 4s, then 3s |
| `controller.attestation-aggregation-delay` | 2/3 of the slot | `AGGREGATE_DUE_BPS_GLOAS` | 1/2 of the slot | 8s, then 6s |
| `controller.max-sync-committee-message-delay` | 1/3 of the slot | `SYNC_MESSAGE_DUE_BPS_GLOAS` | 1/4 of the slot | 4s, then 3s |
| `controller.sync-committee-aggregation-delay` | 2/3 of the slot | `CONTRIBUTION_DUE_BPS_GLOAS` | 1/2 of the slot | 8s, then 6s |

### Overriding the deadlines

These options are unset by default. Leave an option unset or set it to `0` to keep the derived deadline. A nonzero value overrides the deadline for pre-Gloas slots only. From the first Gloas slot onward, Vouch ignores these overrides. There is no way to set a Gloas deadline: an operator who set an earlier deadline on purpose, for example to give a slow or distributed signer more time, gets the later spec deadline from the first Gloas slot onwards. Vouch logs a warning at startup for each of these options that is set to a non-zero value.

A value must be a positive duration with a unit that is less than the slot duration, such as `2s`, or `0` to derive the deadline from the chain specification. Vouch refuses to start on any other value, including a number without a unit, a negative duration, or a duration at or past the end of the slot.

### controller.max-attestation-delay

This is a deprecated duration parameter that applies to pre-Gloas slots only. It defaults to a third of the slot duration, `4s` on a 12-second slot. Gloas slots always use `ATTESTATION_DUE_BPS_GLOAS`, `3s` on a 12-second slot. It defines the maximum time that Vouch will wait from the start of a slot for a block before attesting on the basis that the slot is empty.

This option does not override the spec-derived deadline used by `multiinstance.static-delay.attester-delay`.

### controller.attestation-aggregation-delay

This is a deprecated duration parameter that applies to pre-Gloas slots only. It defaults to two thirds of the slot duration, `8s` on a 12-second slot. Gloas slots always use `AGGREGATE_DUE_BPS_GLOAS`, `6s` on a 12-second slot. It defines the time that Vouch will wait from the start of a slot before aggregating existing attestations.

### controller.max-sync-committee-message-delay

This is a deprecated duration parameter that applies to pre-Gloas slots only. It defaults to a third of the slot duration, `4s` on a 12-second slot. Gloas slots always use `SYNC_MESSAGE_DUE_BPS_GLOAS`, `3s` on a 12-second slot. It defines the maximum time that Vouch will wait from the start of a slot for a block before generating sync committee messages on the basis that the slot is empty.

### controller.sync-committee-aggregation-delay

This is a deprecated duration parameter that applies to pre-Gloas slots only. It defaults to two thirds of the slot duration, `8s` on a 12-second slot. Gloas slots always use `CONTRIBUTION_DUE_BPS_GLOAS`, `6s` on a 12-second slot. It defines the time that Vouch will wait from the start of a slot before aggregating existing sync committee messages.
