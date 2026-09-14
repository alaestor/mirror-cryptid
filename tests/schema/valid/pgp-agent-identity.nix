# A second certifying identity whose subkeys sign on an operator's behalf, so that an
# agent's signature is distinguishable from the human's and the human's signing key can
# hold a strict touch policy without agents making it unusable.
#
# Everything here is expressible today: the second identity is an ordinary `certification`
# primary, and the agent's signing key is an ordinary `host-resident` subkey naming it
# through `certifiedBy`. What is *not* here is the certification linking the two identities
# -- the artifact asserting that `alice/primary` vouches for `alice/agent-primary`. That is
# a third-party certification, which `certifiedBy` cannot express: `certifiedBy` binds a
# subkey to its own primary, a different relation from one primary vouching for another.
{
  schemaVersion = 1;

  vault.provider = "luks";

  settings = {
    warnings-as-errors = false;
    diagnostics = {
      # Two certification primaries live in this schema and neither is on a token, so the
      # hardware-sole-certifier diagnostic has nothing to say here; it stays `warn` to match
      # the rest of the corpus rather than to suppress anything.
      sole-certifier = "warn";
      rotation-overdue = "warn";
    };
  };

  identities.alice.meta.description = "Personal identity.";

  credentials = {
    # The human. Eternal, offline, and the root of everything the operator signs as
    # themselves.
    "alice/primary" = {
      type = "pgp";
      identity = "alice";
      purpose = "certification";
      policy.maxExposure = "offline";
      policy.rotationCadence = "never";
      meta.description = "Eternal offline certification primary.";
      config = {
        algorithm = "ed25519";
        userids = [ "Alice Adams <alice@example.org>" ];
        expiry = "never";
      };
    };

    # The delegate. A separate primary with its own user ID, so a verifier reading a commit
    # signature sees the agent identity by name rather than seeing the human's. It is
    # `offline` rather than `never`-expiring: this identity is meant to be revocable and
    # reissuable without ceremony, which is the whole reason it is not the human's key.
    "alice/agent-primary" = {
      type = "pgp";
      identity = "alice";
      purpose = "certification";
      policy.maxExposure = "offline";
      policy.rotationCadence = "13mo";
      meta.description = "Certifying identity for work agents do on alice's behalf.";
      config = {
        algorithm = "ed25519";
        userids = [ "Alice Adams (agents) <alice+agents@example.org>" ];
        expiry = "13mo";
      };
    };

    # What an agent actually signs with: on the host, unprotected by a touch policy, and
    # rotated often enough that its exposure is bounded by time rather than by hardware.
    # The short cadence is the containment story, and it is affordable precisely because
    # `alice/agent-primary` sits in the vault rather than in a safe -- reissuing this needs
    # an unlocked vault, not a trip to the airgapped primary.
    "alice/agent-sign" = {
      type = "pgp";
      identity = "alice";
      purpose = "signing";
      policy.maxExposure = "host-resident";
      host = "workstation";
      policy.rotationCadence = "3mo";
      meta.description = "Agent commit-signing subkey; rotated frequently.";
      config = {
        algorithm = "ed25519";
        expiry = "3mo";
        certifiedBy = "alice/agent-primary.private";
      };
    };
  };

  # The link between the two identities: `alice/primary` vouches publicly for the user ID
  # `alice/agent-primary` carries. Nothing requires this -- a forge matches a signature's
  # key ID against keys registered on the account and never consults a web of trust -- but
  # it makes the delegation verifiable offline and independent of any one forge's registry,
  # which is what makes revoking the delegate meaningful rather than administrative.
  outputs."agent-certified" = {
    mechanism = "pgp-certify";
    class = "public";
    config = {
      material = "alice/agent-primary.public";
      certifier = "alice/primary.private";
    };
  };
}
