# An empty provision.<applet> block asks for provisioning without saying what to
# provision -- refused rather than guessed at (ADR-0054).
{
  schemaVersion = 1;
  vault.provider = "luks";
  devices.yubikey-primary.provision.openpgp = { };
}
