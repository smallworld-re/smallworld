# Runtime and shell assembly for the main SmallWorld flake.
#
# The Python package graph lives in `python-packages.nix`. This module takes
# that graph and turns it into the things users interact with:
#   - `nix develop`
#   - `nix build`
#   - downstream helper functions like `smallworld.lib.mkPython`
#
# If you are new to Nix, this file answers:
# "How do the raw packages become a usable shell or runtime environment?"
{
  aflplusplusPackages,
  lib,
  inputs,
  mkLockedVirtualenv,
  mkPythonSet,
  mkSmallworldPythonModule,
  pkgsFor,
  pythonFor,
  pythonSets,
  runtimeSelection,
  devSelection,
}:

let
  binaryninja = inputs.binaryninja or null;
  binjaZip = inputs.binjaZip or null;

  ghidraInstallDir = ghidra: "${ghidra}/lib/ghidra";

  # The JDK pyghidra launches Ghidra with. This has to satisfy the
  # `application.java.min` of whatever Ghidra nixpkgs ships, which is not
  # necessarily nixpkgs' default `jdk`: Ghidra 12.2 needs Java 25 while
  # `pkgs.jdk` is still 21, and Ghidra's launcher rejects the older one as an
  # "unsupported java version". nixpkgs' ghidra does not expose the JDK it
  # was built with, so keep this in step with it by hand.
  ghidraJdk = pkgs: pkgs.jdk25;

  # Ghidra with SmallWorld's 8051, AVR8, TriCore and Xtensa language fixes;
  # see nix/ghidra.nix.
  ghidraFor = pkgs: pkgs.callPackage ./ghidra.nix { jdk = ghidraJdk pkgs; };

  # Ghidra is the only tool in the regular runtime that needs both binaries on
  # PATH and matching environment variables in every shell/program wrapper.
  mkGhidraRuntime = pkgs: {
    tools = [
      (ghidraFor pkgs)
      (ghidraJdk pkgs)
    ];

    env = {
      GHIDRA_INSTALL_DIR = ghidraInstallDir (ghidraFor pkgs);
      JAVA_HOME = ghidraJdk pkgs;
    };

    setupHook = ''
      export GHIDRA_INSTALL_DIR=${ghidraInstallDir (ghidraFor pkgs)}
      export JAVA_HOME=${ghidraJdk pkgs}
    '';
  };

  # Berkeley TestFloat, for the `testfloat` scenario. Built from upstream (see
  # nix/testfloat.nix); its `testfloat_gen`/`testfloat_ver` pair has to be on
  # PATH at *test* time, not build time, because the harness pipes emulated FPU
  # results between them. Linux only - upstream ships no Darwin build
  # configuration.
  #
  # Deliberately NOT part of `runtimeToolsFor`: that list feeds `mkRuntimeEnv`,
  # which is `packages.default` and the contents of `dockerImage`, so putting a
  # test-only conformance suite there would fetch and compile SoftFloat-3e plus
  # TestFloat-3e for every library consumer and bake it into the published
  # image. Only the developer shell - which is what CI runs the scenarios
  # under - needs it.
  testfloatFor =
    system:
    let
      pkgs = pkgsFor system;
      host = pkgs.stdenv.hostPlatform;
    in
    # Upstream's `Linux-x86_64-GCC` build directory sets LITTLEENDIAN and asks
    # for `unsigned __int128`, so it serves any little-endian 64-bit Linux host
    # and nothing else - a bare `isLinux` gate would offer i686/armv7 builds
    # that fail inside SoftFloat.
    lib.optional (host.isLinux && host.is64bit && host.isLittleEndian) (
      pkgs.callPackage ./testfloat.nix { }
    );

  runtimeToolsFor =
    system:
    let
      pkgs = pkgsFor system;
      ghidra = mkGhidraRuntime pkgs;
      aflplusplus =
        if system == "aarch64-darwin" then aflplusplusPackages.${system}.aflplusplus else pkgs.aflplusplus;
      # Berkeley TestFloat, for the `testfloat` scenario. Built from upstream
      # (see nix/testfloat.nix); its `testfloat_gen`/`testfloat_ver` pair has to
      # be on PATH at *test* time, not build time, because the harness pipes
      # emulated FPU results between them. Linux only - upstream ships no
      # Darwin build configuration.
      testfloat = lib.optional pkgs.stdenv.hostPlatform.isLinux (pkgs.callPackage ./testfloat.nix { });
    in
    [
      aflplusplus
      pkgs.z3
    ]
    ++ testfloat
    ++ ghidra.tools;

  # `buildEnv` is how we merge several derivations into one user-facing
  # environment. The extra setup-hook plumbing below is what keeps PATH,
  # PYTHONPATH, JAVA_HOME, and similar shell state working after the merge.
  mkBuildEnvWithHook =
    {
      pkgs,
      name,
      paths,
      setupHookInputs ? [ ],
      extraSetupHook ? "",
      extraPostBuild ? "",
      pathsToLink ? [
        "/bin"
        "/nix-support"
      ],
      nativeBuildInputs ? [ ],
    }:
    pkgs.buildEnv {
      inherit
        name
        paths
        pathsToLink
        nativeBuildInputs
        ;
      ignoreCollisions = true;

      postBuild = ''
        if [ -L "$out/nix-support" ]; then rm -f "$out/nix-support"; fi
        mkdir -p "$out/nix-support"
        if [ -e "$out/nix-support/setup-hook" ]; then rm -f "$out/nix-support/setup-hook"; fi
        : > "$out/nix-support/setup-hook"
      ''
      + lib.concatMapStrings (hookInput: ''
        if [ -f "${hookInput}/nix-support/setup-hook" ]; then
          cat "${hookInput}/nix-support/setup-hook" >> "$out/nix-support/setup-hook"
        fi
      '') setupHookInputs
      + lib.optionalString (extraSetupHook != "") ''
        cat >> "$out/nix-support/setup-hook" <<'EOF'
        ${extraSetupHook}
        EOF
      ''
      + extraPostBuild;
    };

  # Start from a locked SmallWorld Python environment and optionally layer a
  # few ordinary nixpkgs Python packages on top. This is the shared base for
  # both the default runtime and downstream helper envs.
  mkAugmentedPythonEnv =
    {
      system,
      name,
      basePythonEnv,
      extraPythonPackages ? (_: [ ]),
      python ? pythonFor system,
    }:
    let
      pkgs = pkgsFor system;
      extraPython = extraPythonPackages python.pkgs;
      extraPythonEnv = if extraPython == [ ] then null else python.withPackages (_: extraPython);
    in
    if extraPythonEnv == null then
      basePythonEnv
    else
      mkBuildEnvWithHook {
        inherit pkgs name;
        paths = [
          basePythonEnv
          extraPythonEnv
        ];
        setupHookInputs = [ basePythonEnv ];
        extraSetupHook = ''
          export PYTHONPATH=${extraPythonEnv}/${python.sitePackages}''${PYTHONPATH:+:$PYTHONPATH}
        '';
      };

  # Add the standard SmallWorld native toolchain to a Python environment.
  mkRuntimeEnv =
    {
      system,
      name,
      pythonEnv,
      extraPackages ? [ ],
      extraSetupHook ? "",
    }:
    let
      pkgs = pkgsFor system;
      ghidra = mkGhidraRuntime pkgs;
    in
    mkBuildEnvWithHook {
      inherit pkgs name;
      paths = [ pythonEnv ] ++ runtimeToolsFor system ++ extraPackages;
      setupHookInputs = [ pythonEnv ];
      extraSetupHook = ghidra.setupHook + extraSetupHook;
    };

  # Root packages and downstream envs both come from the same assembly path:
  # locked Python env first, then runtime tools, then any caller extras.
  mkLockedRuntimeEnv =
    {
      system,
      name,
      selection,
      extraPythonPackages ? (_: [ ]),
      extraPackages ? [ ],
    }:
    let
      pythonEnv = mkAugmentedPythonEnv {
        inherit system extraPythonPackages;
        name = "${name}-python";
        basePythonEnv = mkLockedVirtualenv system "${name}-locked-python" selection;
      };
    in
    mkRuntimeEnv {
      inherit
        system
        name
        pythonEnv
        extraPackages
        ;
    };

  mkDownstreamEnv =
    {
      system,
      name ? "smallworld-re-env",
      extraPythonPackages ? (_: [ ]),
      extraPackages ? [ ],
    }:
    mkLockedRuntimeEnv {
      inherit
        system
        name
        extraPythonPackages
        extraPackages
        ;
      selection = runtimeSelection;
    };

  mkDownstreamShell =
    {
      system,
      name ? "smallworld-shell",
      extraPythonPackages ? (_: [ ]),
      extraPackages ? [ ],
      packages ? [ ],
      env ? { },
      shellHook ? "",
    }:
    let
      pkgs = pkgsFor system;
      runtimeEnv = mkDownstreamEnv {
        inherit system extraPythonPackages extraPackages;
        name = "${name}-env";
      };
    in
    pkgs.mkShell {
      packages = [ runtimeEnv ] ++ packages;
      inherit env shellHook;
    };

  defaultMkPythonExtras =
    python:
    [
      "emu-ghidra"
      "emu-panda"
      "emu-unicorn"
    ]
    ++ lib.optional (lib.versionAtLeast python.pythonVersion "3.10") "emu-angr";

  mkPythonRuntimeSupport =
    {
      pkgs,
      smallworldExtras,
    }:
    let
      ghidra = mkGhidraRuntime pkgs;
      needsGhidra = builtins.elem "emu-ghidra" smallworldExtras;
    in
    {
      paths = lib.optionals needsGhidra ghidra.tools;
      env = lib.optionalAttrs needsGhidra ghidra.env;
      setupHook = lib.optionalString needsGhidra ghidra.setupHook;
      nativeBuildInputs = lib.optionals needsGhidra [ pkgs.makeWrapper ];

      extraPostBuild = lib.optionalString needsGhidra ''
        for program in "$out"/bin/*; do
          if [ -f "$program" ] && [ -x "$program" ]; then
            wrapProgram "$program" \
              --set-default GHIDRA_INSTALL_DIR ${ghidra.env.GHIDRA_INSTALL_DIR} \
              --set-default JAVA_HOME ${ghidra.env.JAVA_HOME}
          fi
        done
      '';
    };

  # Build a Python interpreter whose `python.pkgs` set exposes `smallworld`
  # without requiring downstream callers to install a global nixpkgs overlay.
  # This is the main user-facing helper API for other flakes.
  mkDownstreamPython =
    {
      pkgs,
      system ? pkgs.stdenv.hostPlatform.system,
      python ? pythonFor system,
      smallworldExtras ? defaultMkPythonExtras python,
      packageOverrides ? (_: _: { }),
    }:
    let
      runtimeSupport = mkPythonRuntimeSupport {
        inherit pkgs smallworldExtras;
      };

      pythonSet = mkPythonSet {
        inherit system pkgs python;
      };

      pythonWithSmallworld = python.override {
        packageOverrides = lib.composeExtensions (
          py-final: _py-prev:
          let
            smallworldModule = mkSmallworldPythonModule {
              inherit pythonSet py-final smallworldExtras;
            };
          in
          {
            smallworld = smallworldModule;
            "smallworld-re" = smallworldModule;
          }
        ) packageOverrides;
      };
    in
    pythonWithSmallworld
    // {
      withPackages =
        packageSelector:
        let
          baseEnv = pythonWithSmallworld.withPackages packageSelector;
        in
        mkBuildEnvWithHook {
          inherit pkgs;
          name = baseEnv.name;
          paths = [ baseEnv ] ++ runtimeSupport.paths;
          pathsToLink = [ "/" ];
          setupHookInputs = [ baseEnv ];
          extraSetupHook = runtimeSupport.setupHook;
          nativeBuildInputs = runtimeSupport.nativeBuildInputs;
          extraPostBuild = runtimeSupport.extraPostBuild;
        };
    };

  mkDownstreamPythonShell =
    {
      pkgs,
      system ? pkgs.stdenv.hostPlatform.system,
      python ? pythonFor system,
      smallworldExtras ? defaultMkPythonExtras python,
      packageOverrides ? (_: _: { }),
      extraPythonPackages ? (_: [ ]),
      packages ? [ ],
      env ? { },
      shellHook ? "",
    }:
    let
      runtimeSupport = mkPythonRuntimeSupport {
        inherit pkgs smallworldExtras;
      };

      smallworldPython = mkDownstreamPython {
        inherit
          pkgs
          system
          python
          smallworldExtras
          packageOverrides
          ;
      };

      pythonEnv = smallworldPython.withPackages (ps: [ ps.smallworld ] ++ extraPythonPackages ps);
    in
    pkgs.mkShell {
      packages = [ pythonEnv ] ++ packages;
      env = runtimeSupport.env // env;
      inherit shellHook;
    };

  binaryNinjaFor =
    system:
    if binaryninja != null && binjaZip != null then
      let
        binaryNinjaPackages = binaryninja.packages.${system};
      in
      binaryNinjaPackages.binary-ninja-ultimate-wayland.override {
        overrideSource = binjaZip;
      }
    else
      null;

  mkDeveloperShell =
    system:
    let
      pkgs = pkgsFor system;
      binaryNinja = binaryNinjaFor system;
      runtimeEnv = mkLockedRuntimeEnv {
        inherit system;
        name = "smallworld-re-dev-env";
        selection = devSelection;
        extraPythonPackages = ps: [ ps.coverage ];
      };
    in
    pkgs.mkShell {
      packages = [
        runtimeEnv
        # The shellHook below uses `git rev-parse` to find the repo root.
        pkgs.git
        pkgs.uv
        pkgs.nixfmt
        pkgs.nixfmt-tree
      ]
      # `testfloat_gen`/`testfloat_ver` for the `testfloat` scenario; see
      # `testfloatFor`. Developer shell only, not the runtime closure.
      ++ testfloatFor system
      ++ lib.optional (binaryNinja != null) binaryNinja;

      hardeningDisable = [ "all" ];

      shellHook = ''
        # Let package setup hooks populate PYTHONPATH. Clearing it here breaks
        # layered developer-only modules like `coverage`.
        export REPO_ROOT=$(git rev-parse --show-toplevel)
        ${lib.optionalString (binaryNinja != null) "export BINJA_PATH=${binaryNinja}"}
        # Keep the live checkout ahead of the locked Nix environment so source
        # edits are reflected immediately in the developer shell.
        export PYTHONPATH=$REPO_ROOT${
          lib.optionalString (binaryNinja != null) ":${binaryNinja}/opt/binaryninja/python"
        }''${PYTHONPATH:+:$PYTHONPATH}
      '';
    };

  mkLintShell =
    system:
    let
      pkgs = pkgsFor system;
      python = pythonFor system;
      # nixpkgs' isort runs its own install checks against `pylama`, which
      # pulls in `vulture`, whose test suite links `numpy`/`scipy`. That drags
      # a from-source scientific-computing build into a plain formatter
      # shell, so skip checks for the binary we only run as a CLI tool.
      isort = python.pkgs.isort.overridePythonAttrs (_: {
        doCheck = false;
        doInstallCheck = false;
      });
    in
    pkgs.mkShell {
      packages = [
        python.pkgs.black
        python.pkgs.flake8
        isort
        python.pkgs.mypy
        pkgs.nixfmt
        pkgs.nixfmt-tree
      ];

      hardeningDisable = [ "all" ];
    };

  mkPackageOutputs =
    system:
    let
      pkgs = pkgsFor system;
      pythonSet = pythonSets.${system};
      binaryNinja = binaryNinjaFor system;

      lockedRuntimePython = mkLockedVirtualenv system "smallworld-re-env" runtimeSelection;
      runtimeEnv = mkDownstreamEnv {
        inherit system;
        name = "smallworld-re-env";
      };
    in
    {
      # `nix build` with no target builds the full runtime environment.
      default = runtimeEnv;

      # Build just the Python package artifact with:
      #   nix build .#smallworld-re
      "smallworld-re" = pythonSet.smallworld-re;

      dockerImage =
        let
          hasBinaryNinja = binaryNinja != null;
        in
        pkgs.dockerTools.buildImage {
          name = "smallworld-re";
          tag = "latest";

          copyToRoot = pkgs.buildEnv {
            name = "smallworld-root";
            paths = [
              pkgs.dockerTools.usrBinEnv
              pkgs.dockerTools.binSh
              pkgs.dockerTools.caCertificates
              pkgs.dockerTools.fakeNss
              pkgs.coreutils
              pkgs.unzip
              pkgs.dbus.lib
              pkgs.stdenv.cc.cc.lib
              lockedRuntimePython
            ]
            ++ runtimeToolsFor system
            ++ lib.optional hasBinaryNinja binaryNinja;

            pathsToLink = [
              "/bin"
              "/etc"
              "/var"
              "/lib"
            ]
            ++ lib.optional hasBinaryNinja "/opt";
          };

          config = {
            Cmd = [ "/bin/sh" ];
            Env = [
              "LD_LIBRARY_PATH=/lib"
              "GHIDRA_INSTALL_DIR=${ghidraInstallDir (ghidraFor pkgs)}"
              "JAVA_HOME=${ghidraJdk pkgs}"
            ];
          };
        };
    }
    // lib.optionalAttrs (binaryNinja != null) {
      binaryninja-ultimate = binaryNinja;
    };
in
{
  inherit
    mkDeveloperShell
    mkLintShell
    mkDownstreamPython
    mkDownstreamPythonShell
    mkPackageOutputs
    ;
}
