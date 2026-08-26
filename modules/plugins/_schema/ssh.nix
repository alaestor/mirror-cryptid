# The ssh credential plugin's schema module: what it can do, and what it adds to the
# declaration language. A file rather than an inline attrset for the same reason pgp.nix
# and age.nix are: the runtime schema evaluator names composed plugins by path (see
# modules/core/package.nix).
{
  # An SSH key authenticates. It signs to do it, but `signing` in cryptid's vocabulary is
  # signing *documents* -- and this plugin will not mint a key for that, because a key
  # whose signatures a host accepts as a login is not one to hand arbitrary payloads to.
  purposes = [ "authentication" ];

  credential =
    { lib, ... }:
    {
      options.algorithm = lib.mkOption {
        type = lib.types.enum [
          "ed25519"
          "ecdsa-p256"
        ];
        description = ''
          The concrete key algorithm, in OpenSSH's own vocabulary rather than a free
          string. Deliberately shorter than the format's full list: `rsa` and `dsa` are
          absent because nothing here wants to mint them, and the `-sk` variants
          (`ed25519-sk`, `ecdsa-sk`) are hardware and arrive with
          plan/09-hardware-credentials. Only this plugin interprets it -- equality across
          two curve names is a coincidence of spelling, not compatibility (ADR-0038).
        '';
      };
    };

  # No `references`: an SSH key names no other credential. A certificate would -- it names
  # the CA that signed it -- which is one of the things certificates would change here, and
  # is why they are not implemented yet.

  schema =
    {
      lib,
      config,
      credentials,
      ...
    }:
    {
      config.assertions = lib.concatLists (
        lib.mapAttrsToList (
          name: group:
          let
            members = lib.filter (member: credentials ? ${member.name}) group.members;
            sshMembers = lib.all (member: credentials.${member.name}.type == "ssh") members;
          in
          [
            {
              # `mutually-encryptable` asks whether every member can be a recipient
              # alongside every other. An SSH authentication key has no encryption mode at
              # all, and the file this plugin materializes is `authorized_keys` -- a list
              # of independent grants, where no operation involves two members at once. So
              # the policy is not false here, it is unanswerable, and refusing it is
              # honest where quietly ignoring it would let a schema claim a guarantee
              # nothing checks. Untouched by ADR-0048/recipes here -- this plugin is not
              # migrated in this task, see
              # plan/06-ssh-and-the-plugin-contract/06-migrate-the-plugins-to-recipes. What
              # an SSH group *would* want to gate on -- every grant in the file still being
              # one a member can use -- has no way to be declared yet; see
              # plan/06-ssh-and-the-plugin-contract/04-grilling-what-ssh-breaks.
              assertion = members != group.members || !sshMembers || !group.policy.mutually-encryptable;
              message = "group '${name}' requires mutual encryptability, which SSH keys cannot be asked for: they have no encryption mode, and an authorized_keys file grants each member access on its own";
            }
          ]
        ) config.groups
      );
    };
}
