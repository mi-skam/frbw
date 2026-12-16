{
  description = "frbw, a command-line client for Bitwarden and Vaultwarden";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";

  outputs =
    { nixpkgs, ... }:
    {
      overlays.default = final: _: {
        frbw = final.callPackage ./default.nix { };
      };

      packages = nixpkgs.lib.genAttrs [
        "aarch64-darwin"
        "aarch64-linux"
        "x86_64-linux"
      ] (system: rec {
        frbw = nixpkgs.legacyPackages.${system}.callPackage ./default.nix { };
        default = frbw;
      });
    };
}
