# One formatter for the whole tree, driven by treefmt and reachable both as
# `nix fmt` and as a check.
{
  perSystem =
    { pkgs, ... }:
    let
      settings = (pkgs.formats.toml { }).generate "treefmt.toml" {
        excludes = [
          # A generated artifact (see nucleus); reformatting it would put the formatter
          # and nucleus's own diff check in permanent disagreement.
          "flake.nix"
          # Vendored, and upstream's to format.
          "nucleus/**"
        ];

        formatter = {
          nix = {
            command = "nixfmt";
            includes = [ "*.nix" ];
          };
          python = {
            command = "ruff";
            options = [ "format" ];
            includes = [ "*.py" ];
          };
          shell = {
            command = "shfmt";
            options = [
              "--indent"
              "2"
              "--write"
            ];
            includes = [ "*.sh" ];
          };
        };
      };

      treefmt = pkgs.writeShellApplication {
        name = "treefmt";
        runtimeInputs = [
          pkgs.treefmt
          pkgs.nixfmt-rfc-style
          pkgs.ruff
          pkgs.shfmt
        ];
        text = ''exec treefmt --config-file ${settings} --tree-root "$PWD" "$@"'';
      };
    in
    {
      formatter = treefmt;
    };
}
