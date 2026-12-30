{
  description = "GitHub CLI extension for Dependabot alerts and security updates";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { nixpkgs, ... }:
    let
      forSystems = nixpkgs.lib.genAttrs [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];
    in {
      packages = forSystems (system:
        let pkgs = nixpkgs.legacyPackages.${system};
        in rec {
          gh-dependabot = pkgs.callPackage ./package.nix { };
          default = gh-dependabot;
        });

      devShells = forSystems (system:
        let pkgs = nixpkgs.legacyPackages.${system};
        in {
          default = pkgs.mkShell {
            packages = [ pkgs.go pkgs.gh ];
          };
        });
    };
}
