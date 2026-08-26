# The age credential plugin's schema module: what it can do, and what it adds to the
# declaration language. A file rather than an inline attrset for the same reason pgp.nix
# is: the runtime schema evaluator names composed plugins by path (see modules/core/package.nix).
{
  # age is encryption-only, mechanically: there is no signing or authentication mode, and
  # a bare keypair carries no identity to certify.
  purposes = [ "encryption" ];

  credential =
    { lib, ... }:
    {
      options.algorithm = lib.mkOption {
        type = lib.types.enum [
          "x25519"
          "mlkem768x25519"
        ];
        description = ''
          The concrete keypair algorithm, in age's own vocabulary rather than a free
          string: the format defines exactly these values (growing only when a hardware
          recipient arrives, see plan/09-hardware-credentials), so recording them as an
          enum records a fact rather than a preference, and a typo becomes a Nix refusal
          instead of a runtime one (ADR-0038, schema.md's "Algorithm compatibility"). Only
          this plugin interprets it -- equality across two curve names is a coincidence of
          spelling, not compatibility.
        '';
      };
    };

  # No `references`: age has nothing that names another credential the way a future PGP
  # subkey's `certifiedBy` would (ADR-0040). No `schema` block yet either --
  # `mutually-encryptable`'s algorithm assertion mirrors pgp's own but is a group concept,
  # and this segment's group materialization is the next task, not this one.
}
