{
  description = "chomp - PQC-compliant keysmash encryption (ML-KEM-768 + AES-256-GCM)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs { inherit system; };
        lib = pkgs.lib;

        chompPkg = pkgs.stdenv.mkDerivation {
          pname = "chomp";
          version = "0.1.0";
          src = lib.cleanSource ./.;

          nativeBuildInputs = [ pkgs.pkg-config ];
          buildInputs = [ pkgs.openssl ];

          buildPhase = ''
            runHook preBuild
            $CC -O2 -Wall -Wextra \
              $(pkg-config --cflags libcrypto) \
              chomp.c -o chomp \
              $(pkg-config --libs libcrypto)
            if [ -f unchomp.c ]; then
              $CC -O2 -Wall -Wextra \
                $(pkg-config --cflags libcrypto) \
                unchomp.c -o unchomp \
                $(pkg-config --libs libcrypto)
            fi
            runHook postBuild
          '';

          installPhase = ''
            runHook preInstall
            install -Dm755 chomp $out/bin/chomp
            if [ -f unchomp ]; then
              install -Dm755 unchomp $out/bin/unchomp
            fi
            runHook postInstall
          '';

          meta = with lib; {
            description = "PQC-compliant keysmash encryption using ML-KEM-768 and AES-256-GCM";
            homepage = "https://github.com/mmwolf212/Chomp";
            platforms = platforms.unix;
            mainProgram = "chomp";
          };
        };
      in
      {
        packages = {
          default = chompPkg;
          chomp = chompPkg;
        };

        apps.default = {
          type = "app";
          program = "${chompPkg}/bin/chomp";
        };

        devShells.default = pkgs.mkShell {
          packages = [ pkgs.openssl pkgs.pkg-config pkgs.gcc pkgs.gnumake ];
        };
      });
}
