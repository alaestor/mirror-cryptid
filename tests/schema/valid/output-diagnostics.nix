let
  base = import ./full.nix;
in
base
// {
  settings.diagnostics = {
    age-encrypt-currency = "error";
    pgp-revoke-currency = "warn";
    pgp-certify-currency = "info";
    ssh-piv-landing-drift = "error";
    ssh-piv-landing-unconfirmed = "warn";
    ssh-piv-landing-nothing-recorded = "info";
  };
}
