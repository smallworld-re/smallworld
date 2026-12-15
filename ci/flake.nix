# CI-only flake for smallworld-re.
#
# The main flake exposes the package and developer shell that downstream users
# should consume. This separate flake keeps heavyweight test/demo toolchains
# out of that public interface.
{
  description = "smallworld-re CI outputs";

  inputs = {
    smallworld.url = "..";
    nixpkgs.follows = "smallworld/nixpkgs";

    # Xtensa cross-compiler used to build some test binaries.
    nixpkgs-esp-dev = {
      url = "github:mirrexagon/nixpkgs-esp-dev";
      flake = false;
    };

    # Zephyr tooling only needed for the RTOS demo artifact.
    zephyr-nix = {
      url = "github:adisbladis/zephyr-nix";
      inputs.nixpkgs.follows = "nixpkgs";
      inputs.pyproject-nix.follows = "smallworld/pyproject-nix";
    };
    west2nix = {
      url = "github:adisbladis/west2nix";
      inputs.nixpkgs.follows = "nixpkgs";
      inputs.zephyr-nix.follows = "zephyr-nix";
    };
  };

  outputs =
    {
      nixpkgs,
      nixpkgs-esp-dev,
      zephyr-nix,
      west2nix,
      ...
    }:
    let
      lib = nixpkgs.lib;
      systems = lib.systems.flakeExposed;
      forAllSystems = lib.genAttrs systems;
      pkgsFor = system: nixpkgs.legacyPackages.${system};
      x86LinuxPkgs = pkgsFor "x86_64-linux";
      mkX86LinuxBinaryFixup =
        {
          pkgs,
          runtimeLibraries,
          wrapWithQemu ? false,
        }:
        let
          x86LibPath = "${lib.makeLibraryPath runtimeLibraries}:$out/lib:$out/lib64";
        in
        ''
          x86_interp=${x86LinuxPkgs.stdenv.cc.bintools.dynamicLinker}
          x86_lib_path="${x86LibPath}"
          ${lib.optionalString wrapWithQemu ''
            qemu_x86_64=${pkgs.qemu-user}/bin/qemu-x86_64
          ''}

          find "$out" -type f -perm -0100 | while read -r f; do
            if ! file "$f" | grep -q 'ELF 64-bit LSB .*x86-64'; then
              continue
            fi

            patchelf --set-interpreter "$x86_interp" "$f" || true
            patchelf --set-rpath "$x86_lib_path" "$f" || true

            ${lib.optionalString wrapWithQemu ''
              mv "$f" "$f.real"
              makeWrapper "$qemu_x86_64" "$f" \
                --add-flags "-L ${x86LinuxPkgs.glibc.outPath}" \
                --add-flags "$f.real" \
                --set-default LD_LIBRARY_PATH "$x86_lib_path"
            ''}
          done
        '';

      darwinArtifactSystemFor =
        system: if system == "aarch64-darwin" then "aarch64-linux" else "x86_64-linux";

      mkXtensaGcc =
        system:
        let
          pkgs = pkgsFor system;
        in
        if system == "aarch64-linux" then
          pkgs.stdenv.mkDerivation rec {
            pname = "gcc-xtensa-lx106-elf-bin";
            version = "2020r3";

            src = pkgs.fetchurl {
              url = "https://dl.espressif.com/dl/xtensa-lx106-elf-gcc8_4_0-esp-${version}-linux-amd64.tar.gz";
              hash = "sha256-ChgEteIjHG24tyr2vCoPmltplM+6KZVtQSZREJ8T/n4=";
            };

            nativeBuildInputs = [
              pkgs.file
              pkgs.makeWrapper
              pkgs.patchelf
            ];

            installPhase = ''
              cp -r . "$out"
              ${mkX86LinuxBinaryFixup {
                inherit pkgs;
                runtimeLibraries = [
                  x86LinuxPkgs.stdenv.cc.cc
                  x86LinuxPkgs.zstd
                  x86LinuxPkgs.ncurses
                ];
                wrapWithQemu = true;
              }}
            '';
          }
        else
          pkgs.callPackage "${nixpkgs-esp-dev}/pkgs/esp8266/gcc-xtensa-lx106-elf-bin.nix" { };

      # Espressif's Xtensa toolchain for the ESP32 family, which builds the
      # ESP32 option tests. lx106 binutils, above, only assembles the ESP8266's
      # options; each Xtensa core's binutils knows only its own.
      mkXtensaEspGcc =
        system:
        let
          pkgs = pkgsFor system;
          version = "14.4.0_20261030";
          tarballs = {
            x86_64-linux = {
              arch = "x86_64";
              hash = "sha256-r/xrrSJJyAvwjVJK9J2BvMD7SfD0f8zWxyg69tmafgo=";
            };
            aarch64-linux = {
              arch = "aarch64";
              hash = "sha256-kVbpaqNKZUHHgGMU/cJ+k+HYRxKHVjim8cEHFYbMVJs=";
            };
          };
          tarball = tarballs.${system};
        in
        pkgs.stdenv.mkDerivation {
          pname = "xtensa-esp-elf-bin";
          inherit version;

          src = pkgs.fetchurl {
            url = "https://github.com/espressif/crosstool-NG/releases/download/esp-${version}/xtensa-esp-elf-${version}-${tarball.arch}-linux-gnu.tar.xz";
            inherit (tarball) hash;
          };

          nativeBuildInputs = [ pkgs.autoPatchelfHook ];
          buildInputs = [ pkgs.stdenv.cc.cc.lib ];

          dontConfigure = true;
          dontBuild = true;
          installPhase = ''
            cp -r . "$out"
          '';
        };

      # Unlike TriCore and Xtensa, SuperH is a first-class binutils target in
      # nixpkgs, so there is no prebuilt tarball to patchelf: we just build the
      # cross assembler/linker/objcopy from source. `binutils-unwrapped` is
      # deliberate - the wrapped `binutils` pulls in a bootstrap gcc and a full
      # sh4 glibc, which we do not need because every SuperH test is assembly.
      #
      # The tools come out prefixed `sh4-unknown-linux-gnu-*`, and one build
      # serves SH-4 big/little and SH-2A: `as` takes `-big`/`-little` and
      # `--isa=`, and gates out-of-ISA instructions with "opcode not valid for
      # this cpu variant", so a test source cannot silently drift generations.
      mkSuperHBinutils = system: (pkgsFor system).pkgsCross.sh4.buildPackages.binutils-unwrapped;

      # SPARC is a first-class binutils target too, but nixpkgs has no
      # `pkgsCross` entry for 32-bit SPARC, so instantiate the cross package set
      # from the triple. The assembly tests need only the unwrapped binutils;
      # the C tests use mkSparcGcc below. (zig can assemble SPARC, but its lld
      # cannot link it.) The tools come out prefixed `sparc-unknown-linux-gnu-*`.
      mkSparcBinutils =
        system:
        (import nixpkgs {
          inherit system;
          crossSystem.config = "sparc-unknown-linux-gnu";
        }).buildPackages.binutils-unwrapped;

      # The C tests need a full gcc and glibc, which nixpkgs does not build for
      # 32-bit SPARC out of the box: its glibc platform list stops at V9, even
      # though upstream glibc still supports V8 CPUs with CAS, such as LEON.
      # Target LEON3 so gcc emits V8 code and glibc's atomics have CAS. gcc's
      # libitm uses V9 instructions on SPARC and fails to assemble for LEON,
      # so leave it out, and libsanitizer with it; no test needs either.
      mkSparcPkgs =
        system:
        import nixpkgs {
          inherit system;
          config.allowUnsupportedSystem = true;
          crossSystem = {
            config = "sparc-unknown-linux-gnu";
            gcc.cpu = "leon3";
          };
        };
      mkSparcGcc =
        system:
        let
          sparcPkgs = mkSparcPkgs system;
        in
        sparcPkgs.buildPackages.wrapCC (
          sparcPkgs.buildPackages.gcc.cc.overrideAttrs (old: {
            configureFlags = (old.configureFlags or [ ]) ++ [
              "--disable-libitm"
              "--disable-libsanitizer"
            ];
          })
        );

      # nixpkgs has no V850 platform (lib.systems rejects the CPU type), so
      # there is no pkgsCross toolchain, and LLVM has no V850 target. Build
      # GNU binutils for `v850-elf` from nixpkgs' own binutils source instead;
      # every V850 test is assembly, so no compiler is needed. The tools come
      # out prefixed `v850-elf-*`, and `as -mv850e1`/`-mv850e2`/`-mv850e2v3`
      # pick the core and reject instructions it lacks.
      mkV850Binutils =
        system:
        let
          pkgs = pkgsFor system;
        in
        pkgs.stdenv.mkDerivation {
          pname = "v850-elf-binutils";
          inherit (pkgs.binutils-unwrapped) version src;
          nativeBuildInputs = [
            pkgs.bison
            pkgs.flex
            pkgs.perl
            pkgs.texinfo
          ];
          buildInputs = [ pkgs.zlib ];
          configureFlags = [
            "--target=v850-elf"
            "--disable-gdb"
            "--disable-gdbserver"
            "--disable-gprofng"
            "--disable-libctf"
            "--disable-multilib"
            "--disable-nls"
            "--disable-sim"
            "--disable-werror"
            "--with-system-zlib"
          ];
          enableParallelBuilding = true;
        };

      # zig's assembler is LLVM's, which has no PowerPC VLE support, so the
      # VLE tests use GNU binutils' `as -mvle`. Any PowerPC binutils
      # assembles VLE; the bare-metal EABI one is the embedded e200's own.
      # The tools come out prefixed `powerpc-none-eabi-*`.
      mkPpcVleBinutils = system: (pkgsFor system).pkgsCross.ppc-embedded.buildPackages.binutils-unwrapped;

      mkTricoreGcc =
        system:
        let
          pkgs = pkgsFor system;
          tricoreSrc = pkgs.fetchurl {
            url = "https://github.com/NoMore201/tricore-gcc-toolchain/releases/download/13.4-20250801/tricore-gcc-13.4-20250801-linux.tar.gz";
            hash = "sha256-IiVY76PacDTe8u8cEWE7tYJ+EM782OsjnIFrpYSPnGY=";
          };
        in
        if system == "x86_64-linux" then
          pkgs.stdenv.mkDerivation rec {
            pname = "tricore-gcc-toolchain-bin";
            version = "13.4-20250801";
            src = tricoreSrc;
            sourceRoot = ".";

            nativeBuildInputs = [
              pkgs.file
              pkgs.patchelf
            ];

            installPhase = ''
              mkdir -p "$out"
              cp -r ./* "$out"/
              ${mkX86LinuxBinaryFixup {
                inherit pkgs;
                runtimeLibraries = [
                  x86LinuxPkgs.stdenv.cc.cc
                  x86LinuxPkgs.zstd
                  x86LinuxPkgs.ncurses
                ];
              }}
            '';
          }
        else
          pkgs.stdenv.mkDerivation rec {
            pname = "tricore-gcc-toolchain-bin";
            version = "13.4-20250801";
            src = tricoreSrc;
            sourceRoot = ".";

            nativeBuildInputs = [
              pkgs.file
              pkgs.makeWrapper
              pkgs.patchelf
            ];

            installPhase = ''
              mkdir -p "$out"
              cp -r ./* "$out"/
              ${mkX86LinuxBinaryFixup {
                inherit pkgs;
                runtimeLibraries = [ x86LinuxPkgs.stdenv.cc.cc ];
                wrapWithQemu = true;
              }}
            '';
          };

      mkLinuxArtifacts =
        system:
        let
          pkgs = pkgsFor system;
          xtensaGcc = mkXtensaGcc system;
          xtensaEspGcc = mkXtensaEspGcc system;
          tricoreGcc = mkTricoreGcc system;
          superHBinutils = mkSuperHBinutils system;
          sparcBinutils = mkSparcBinutils system;
          sparcGcc = mkSparcGcc system;
          sparcGlibc = (mkSparcPkgs system).glibc;
          sparcLinuxHeaders = (mkSparcPkgs system).linuxHeaders;
          v850Binutils = mkV850Binutils system;
          ppcVleBinutils = mkPpcVleBinutils system;

          tests = pkgs.callPackage ../tests {
            inherit
              ppcVleBinutils
              sparcBinutils
              sparcGcc
              sparcGlibc
              sparcLinuxHeaders
              superHBinutils
              tricoreGcc
              v850Binutils
              xtensaGcc
              xtensaEspGcc
              ;
            x86_64_glibc_path = x86LinuxPkgs.glibc.outPath;
            # zig 0.17 dropped glibc support for 32-bit PowerPC (only musl
            # remains), so `zig cc -target powerpc-linux...-gnueabi` fails with
            # "unable to provide libc for target". Stay on 0.16 until the PPC
            # C test binaries move to another toolchain.
            zig = pkgs.zig_0_16;
          };

          rtos_demo = pkgs.callPackage ../use_cases/rtos_demo {
            zephyr =
              let
                zephyrPkgs = zephyr-nix.packages.${system};

                # patool's test suite is broken at this nixpkgs
                # revision: a libmagic/`file` update changed archive MIME
                # detection and the archive-program lookup, so ~a dozen of its
                # tests now fail during the build. These are test-environment
                # regressions, not defects in patool itself (which only needs
                # to extract SDK archives), so skip its check phase.
                pythonFixesOverlay = _final: prev: {
                  pythonPackagesExtensions = prev.pythonPackagesExtensions ++ [
                    (_pyfinal: pyprev: {
                      patool = pyprev.patool.overridePythonAttrs (_old: {
                        doCheck = false;
                        doInstallCheck = false;
                      });
                    })
                  ];
                };

                # Only pythonEnv depends on these packages, so rebuild just that
                # against the patched package set (reusing zephyr-nix's own
                # python.nix and its locked inputs); the SDK and host tools are
                # untouched.
                pkgsWithPythonFixes = (pkgsFor system).extend pythonFixesOverlay;
                fixedPythonEnv = pkgsWithPythonFixes.callPackage (zephyr-nix + "/python.nix") {
                  zephyr-src = zephyr-nix.inputs.zephyr;
                  pyproject-nix = zephyr-nix.inputs.pyproject-nix;
                  pkgs = pkgsWithPythonFixes;
                };

                # openocd-zephyr's udevCheckPhase runs udevadm verify, which
                # requires a live kernel udev subsystem absent in CI sandboxes.
                openocdFixed = zephyrPkgs.openocd-zephyr.overrideAttrs (_: {
                  doInstallCheck = false;
                });
              in
              zephyrPkgs
              // {
                pythonEnv = fixedPythonEnv;
                hosttools-nix = zephyrPkgs.hosttools-nix.overrideAttrs (old: {
                  propagatedBuildInputs = map (
                    dep: if dep == zephyrPkgs.openocd-zephyr then openocdFixed else dep
                  ) old.propagatedBuildInputs;
                });
              };
            west2nix = pkgs.callPackage west2nix.lib.mkWest2nix { };
          };
        in
        {
          inherit tests rtos_demo;
        };

      mkLinuxDevShell =
        system:
        let
          pkgs = pkgsFor system;
          artifacts = mkLinuxArtifacts system;
        in
        pkgs.mkShell {
          inputsFrom = [
            artifacts.tests
            artifacts.rtos_demo
          ];

          env = {
            AMD64_SYSROOT = x86LinuxPkgs.glibc.outPath;
            AARCH64_SYSROOT = pkgs.pkgsCross.aarch64-multiplatform.glibc.outPath;
            PPC_SYSROOT = pkgs.pkgsCross.ppc32.glibc.outPath;
            # Matches tests/default.nix.
            SPARC32_LIBC_CFLAGS =
              let
                sparcPkgs = mkSparcPkgs system;
              in
              "-isystem ${sparcPkgs.glibc.dev}/include -isystem ${sparcPkgs.linuxHeaders}/include";
            PPC64_SYSROOT = pkgs.pkgsCross.ppc64.glibc.outPath;
          };

          shellHook = ''
            export ZIG_GLOBAL_CACHE_DIR=/tmp/zig-cache
          '';
        };
    in
    {
      devShells = forAllSystems (
        system:
        if lib.hasSuffix "-linux" system then
          {
            default = mkLinuxDevShell system;
          }
        else
          { }
      );

      # `nix run ./ci#local -- --cores N` replays the pull-request workflow.
      apps = forAllSystems (
        system:
        let
          pkgs = pkgsFor system;
          localCi = pkgs.writeShellApplication {
            name = "smallworld-local-ci";
            runtimeInputs = [
              (pkgs.python312.withPackages (ps: [ ps.pyyaml ]))
              pkgs.git
              pkgs.gnutar
            ];
            text = ''
              exec python3 ${./local.py} "$@"
            '';
          };
        in
        lib.optionalAttrs (lib.hasSuffix "-linux" system) {
          local = {
            type = "app";
            program = lib.getExe localCi;
          };
        }
      );

      packages = forAllSystems (
        system:
        if lib.hasSuffix "-linux" system then
          mkLinuxArtifacts system
        else if lib.hasSuffix "-darwin" system then
          # macOS cannot build these artifacts natively because part of the
          # test bundle generates Linux guest core dumps under qemu-user.
          # Expose a Linux derivation that matches the Linux builder most
          # commonly available for that Mac. Apple Silicon Macs usually have
          # an aarch64-linux builder, while Intel Macs typically use x86_64.
          mkLinuxArtifacts (darwinArtifactSystemFor system)
        else
          { }
      );
    };
}
