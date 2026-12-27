{
  description = "Pre-use checks for Hugging Face models (model-quarantine)";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "aarch64-darwin"
        "x86_64-darwin"
        "aarch64-linux"
        "x86_64-linux"
      ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
      pkgsFor = system: import nixpkgs { inherit system; };
    in
    {
      packages = forAllSystems (
        system:
        let
          pkgs = pkgsFor system;
          picklescan = pkgs.python3Packages.callPackage ./nix/picklescan.nix { };
          gguf-radar = pkgs.python3Packages.callPackage ./nix/gguf-radar.nix { };
          model-quarantine = pkgs.callPackage ./nix/package.nix {
            inherit picklescan gguf-radar;
          };
        in
        {
          inherit picklescan gguf-radar model-quarantine;
          default = model-quarantine;
        }
      );

      apps = forAllSystems (system: {
        default = {
          type = "app";
          program = "${self.packages.${system}.default}/bin/mq";
          meta.description = "Pre-use checks for Hugging Face models";
        };
      });

      homeManagerModules.default = import ./nix/home-manager.nix { inherit self; };

      checks = forAllSystems (
        system:
        let
          pkgs = pkgsFor system;
          pkg = self.packages.${system}.default;
        in
        {
          package = pkg;
          pytest =
            pkgs.runCommand "model-quarantine-pytest"
              {
                nativeBuildInputs = [
                  (pkgs.python3.withPackages (ps: [
                    ps.pytest
                    self.packages.${system}.picklescan
                    self.packages.${system}.gguf-radar
                    ps.huggingface-hub
                    ps.numpy
                    ps.jinja2
                  ]))
                ];
              }
              ''
                export HOME="$TMPDIR/home"
                mkdir -p "$HOME"
                cp -r ${self} source
                chmod -R u+w source
                cd source
                export PYTHONPATH="$PWD/src"
                pytest -q
                touch "$out"
              '';
        }
      );

      formatter = forAllSystems (system: (pkgsFor system).nixfmt);
    };
}
