{
  description = "Logos Execution Zone Core Module";

  # Pull pre-built artifacts from the self-hosted Logos Attic cache(Nix binary cache).
  nixConfig = {
    extra-substituters = [ "https://cache.nix.logos.co/public" ];
    extra-trusted-public-keys = [ "public:l4HrXgL4nw246+LBh2SOJyhz64BoGegOYLheT/iIAPU=" ];
  };

  inputs = {
    # Latest master commit
    logos-module-builder.url = "github:logos-co/logos-module-builder?rev=5f74cdb3cecacde054c68d72fcc0d2cfe2195900";
    # Latest main commit
    nix-bundle-lgx.url = "github:logos-co/nix-bundle-lgx?rev=e65d38263f2e1e6bca274d676684350b0fb54185";
    lez-rust-overlay.url = "github:oxalica/rust-overlay/b2ccad3b67335d368eef49ec48b9c8166858e73d";
    logos-execution-zone = {
      url = "github:logos-blockchain/logos-execution-zone?rev=dad9eaeafcdd426119941a108f30fadede241566";
      inputs.rust-overlay.follows = "lez-rust-overlay";
    };
    # Node 0.4.0, the node the zone SDK's module backend in logos-execution-zone pins.
    blockchain_module = {
      url = "github:logos-blockchain/logos-blockchain-module?ref=0.4.0";
      inputs.logos-module-builder.follows = "logos-module-builder";
    };
  };

  outputs = inputs@{ logos-module-builder, ... }:
    let
      module = logos-module-builder.lib.mkLogosModule {
        src = ./.;
        configFile = ./metadata.json;
        flakeInputs = inputs;
        externalLibInputs = {
          core_ffi = {
            input = inputs.logos-execution-zone;
            # Reaches the node through `blockchain_module` for a `logos-module://` node URL.
            packages.default = "core-module-backend";
          };
        };
        tests = {
          dir = ./tests;
          mockCLibs = [ "core_ffi" ];
        };
      };
    in module // {
      # No Windows build: logos-execution-zone's core library has none.
      # Windows keeps only the contract, so a dependent's Windows build still
      # resolves lez_core (as logos-libp2p-module #112 does).
      packages = module.packages // {
        x86_64-windows = { inherit (module.packages.x86_64-windows) lidl; };
      };
      checks = removeAttrs module.checks [ "x86_64-windows" ];
      devShells = removeAttrs module.devShells [ "x86_64-windows" ];
    };
}
