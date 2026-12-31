# SPDX-FileCopyrightText: 2026 Sophie Smithburg
# SPDX-License-Identifier: GPL-3.0-or-later

{
  description = "ixyk AMD64 semantic-model validation spike";

  nixConfig = {
    extra-substituters = [ "https://ixyk.cachix.org" ];
    extra-trusted-public-keys = [ "ixyk.cachix.org-1:BcMtFvSIYCFngmXH/S8028XN4katnbBRoD898nm3g3M=" ];
  };

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/e7a3ca8092b61ff85b6a45bf863ea2b2d6a661b3";
    ifrl.url = "github:heartpunk/ifrl/main";
    lean4-nix = {
      url = "github:heartpunk/lean4-nix/main";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = { nixpkgs, ifrl, lean4-nix, ... }:
    let
      systems = [ "aarch64-darwin" "x86_64-linux" ];
      environments = nixpkgs.lib.genAttrs systems (system:
        import ./nix/dev-environment.nix { inherit nixpkgs ifrl lean4-nix system; });
    in {
      devShells = nixpkgs.lib.mapAttrs (system: env:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          leanPkgs = import ifrl.inputs.nixpkgs {
            inherit system;
            overlays = [ (ifrl.lib.lean4-nix.readToolchainFile {
              toolchain = ./lean-toolchain;
              binary = true;
            }) ];
          };
        in {
          default = env.shell;
          lean-ci = pkgs.mkShell {
            # Keep the globally registered Python toolchain consistent with
            # the ordinary shell without realizing XED for the Lean graph.
            inherit (env) IXYK_NIX_PYTHON_RUNTIME;
            packages = [
              env.bazel
              leanPkgs.lean
              pkgs.git
              pkgs.python312
              pkgs.zstd
              (import (ifrl.outPath + "/nix/bazel-ci.nix") { inherit pkgs; })
            ];
          };
        }) environments;
      packages = nixpkgs.lib.mapAttrs (system: env: let
        pkgs = import nixpkgs { inherit system; };
        reapi = ifrl.lib.worker {
          inherit pkgs;
          python = pkgs.python312;
          developmentEnvironment = env.package;
          component = "ixyk";
          workerContract = "ixyk-e7a3ca80-python312-lean436-procns-v1";
          clientDependencies = env.package;
          contractProperty = "ixyk-nix-contract";
          endpointEnvironment = "IXYK_REAPI_ENDPOINT";
          workerCpuCount = 2;
          workerMemoryMb = 4096;
        };
      in {
        default = env.package;
        dev-environment = env.package;
      } // nixpkgs.lib.optionalAttrs (system == "x86_64-linux") {
        inherit reapi;
        docker-image = import ./nix/docker-image.nix {
          inherit pkgs reapi;
          development = env.package;
        };
      }) environments;
    };
}
