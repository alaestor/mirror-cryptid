# An SSH key declared for `signing`. It signs, mechanically -- that is how it
# authenticates -- but `signing` in cryptid's vocabulary means signing documents, and the
# ssh plugin declares only `authentication`, so the credential base's own purpose assertion
# refuses this before any plugin sees it.
{
  schemaVersion = 1;
  vault.provider = "luks";
  credentials."alice/laptop-ssh" = {
    type = "ssh";
    purpose = "encryption";
    policy.maxExposure = "offline";
    policy.rotationCadence = "1y";
    config.algorithm = "ed25519";
  };
}
