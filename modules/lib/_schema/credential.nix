# Shared credential base: fields common to every credential regardless of plugin type.
# Plugin-specific options live in each plugin's `credential` module under `config`.
{
  lib,
  credentialTypes,
  purposes,
  identities,
  pluginCredential ? { },
}:
{ config, name, ... }:
{
  options = {
    type = lib.mkOption {
      type = lib.types.enum credentialTypes;
      description = ''
        Selects the plugin whose options apply. The enum is the set of plugins this build
        was composed with, so an undeclared type is unrepresentable rather than checked.
      '';
    };

    purpose = lib.mkOption {
      type = lib.types.enum [
        "certification"
        "signing"
        "encryption"
        "authentication"
      ];
      description = "The capability, never the mechanism.";
    };

    policy.maxExposure = lib.mkOption {
      type = lib.types.enum [
        "offline"
        "hardware"
        "host-resident"
      ];
      description = "Where the secret material is allowed to be (offline, hardware, or host-resident).";
    };

    host = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "The host holding this credential. Required by `host-resident` exposure.";
    };

    identity = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = ''
        The declared identity this credential belongs to. Nullable: a LUKS device secret
        belongs to no person. Also an operator's selector, resolved before dispatch and
        uniformly for every command -- an identity is never a target itself.
      '';
    };

    meta.recovery = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = ''
        Another declared credential's name, or absent. Never a keyword: nothing is
        inferred and nothing is conjured into existence. Exposition only -- it constrains
        nothing, is checked by nothing, and no proof depends on it; the compatibility
        guarantee comes from a group's recipe proof and only from there. It exists so
        `explain` and `RECOVERY.md` can name which vault credential to reach for when a token
        is gone, which a group's undirected membership set cannot say.
      '';
    };

    class = lib.mkOption {
      type = lib.types.enum [ "secret" ];
      default = "secret";
      description = ''
        The credential recipe is secret-class; its individual artifacts have their
        own classes. The
        landing recipe, not exposure policy, decides whether the private artifact
        is minted in the vault or on a device. A card-generated credential's public
        material belongs to its landing.
      '';
    };

    policy.rotationCadence = lib.mkOption {
      type = lib.types.strMatching "(never|[1-9][0-9]*(y|mo|w|d))";
      description = ''
        How often this credential is rotated: a bare duration, e.g. `"13mo"`. Mandatory
        with no default: every credential has a rotation policy even when it has no native
        cryptographic expiry. `"never"` is a legitimate value and means
        something the field's absence does not — a decision was made not to rotate this,
        which is different from the question never having been answered.
      '';
    };

    meta.description = lib.mkOption {
      type = lib.types.str;
      default = "";
      description = "Free text, in place of comments the manifest would throw away.";
    };

    config = lib.mkOption {
      type = lib.types.submoduleWith { modules = [ pluginCredential ]; };
      default = { };
      description = ''
        The owning plugin's own options, contributed by the plugin `type` selects and
        layered here rather than merged onto the credential's root, so a credential can be
        read without first knowing which fields are core's and which are the plugin's.
      '';
    };

    assertions = lib.mkOption {
      type = lib.types.listOf lib.types.attrs;
      internal = true;
      default = [ ];
    };
  };

  config.assertions = [
    {
      assertion = lib.elem config.purpose purposes;
      message = "credential '${name}' declares purpose '${config.purpose}', which the '${config.type}' plugin does not implement";
    }
    {
      assertion =
        config.policy.maxExposure != "host-resident" || (config.host != null && config.host != "");
      message = "credential '${name}' is host-resident but names no host";
    }
    {
      assertion = config.identity == null || lib.elem config.identity identities;
      message = "credential '${name}' names identity '${toString config.identity}', which is not declared";
    }
  ];
}
