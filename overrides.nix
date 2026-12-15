# Small fixes for third-party Python packages pulled in from `uv.lock`.
#
# uv2nix builds almost everything directly from the lock file, but a few
# upstream packages still need extra hints:
#   - some forget to declare `setuptools` as a build dependency
#   - some need a native system library at build time
#   - some ship wheel metadata that is stricter than the versions we lock
#
# This file is applied on top of the uv2nix-generated Python package set.
# In Nix terms, `prev` is the package set before our fixes and `final` is the
# package set after our fixes have been added.
{ pkgs, python }:
final: prev:
let
  # Append extra native build inputs to one package.
  addNativeBuildInputs =
    package: extraInputs:
    prev.${package}.overrideAttrs (old: {
      nativeBuildInputs = (old.nativeBuildInputs or [ ]) ++ extraInputs;
    });

  # Many older Python packages build fine once setuptools is present, even
  # though they forgot to declare it themselves.
  addSetuptools =
    package: addNativeBuildInputs package (final.resolveBuildSystem { setuptools = [ ]; });

  # A small group of packages all need the same setuptools fix.
  setuptoolsOverrides = builtins.listToAttrs (
    map
      (name: {
        inherit name;
        value = addSetuptools name;
      })
      [
        "arpy"
        "bitarray"
        "cppheaderparser"
        "future"
        "markupsafe"
        "mulpyplexer"
        "pyxbe"
        "pyyaml"
        "timeout-decorator"
      ]
  );
in
setuptoolsOverrides
// {
  # angr: tell the linker where to find pyvex's shared library. Use the
  # pyvex locked in `uv.lock` (the one angr imports at runtime) rather than
  # nixpkgs' pyvex, whose version and dependency pins drift from ours.
  angr = prev.angr.overrideAttrs (old: {
    autoPatchelfLibs = [ "${final.pyvex}/lib/python3.12/site-packages/pyvex/lib" ];
  });

  # claripy depends on z3-solver, but nixpkgs' z3 package does not install
  # dist-info metadata, so the wheel runtime dependency check would fail.
  claripy = prev.claripy.overrideAttrs (old: {
    pythonRemoveDeps = (old.pythonRemoveDeps or [ ]) ++ [ "z3-solver" ];
  });

  # cffi: needs the C libffi headers and setuptools to build.
  cffi = addNativeBuildInputs "cffi" (
    [ pkgs.libffi ] ++ final.resolveBuildSystem { setuptools = [ ]; }
  );

  # cle's wheel metadata still hard-pins arpy, but the locked dependency set
  # resolves a newer arpy release. Skip the wheel runtime metadata check.
  cle = prev.cle.overrideAttrs (_old: {
    dontCheckRuntimeDeps = true;
  });

  # pyghidra pins jpype1 too tightly in wheel metadata; nixpkgs already
  # relaxes this so newer jpype1 releases remain usable. Our uv2nix path
  # installs from wheels, so disable the pre-install runtime metadata check.
  pyghidra = prev.pyghidra.overrideAttrs (old: {
    pythonRelaxDeps = (old.pythonRelaxDeps or [ ]) ++ [ "jpype1" ];
    pythonRemoveDeps = (old.pythonRemoveDeps or [ ]) ++ [ "jpype1" ];
    dontCheckRuntimeDeps = true;
  });

  # pypcode: patch its Intel 8051, AVR8, TriCore and Xtensa languages as
  # nix/ghidra.nix patches Ghidra's, so angr emulates them as the hardware
  # does; see nix/patches/ghidra-8051.patch, nix/patches/ghidra-avr8.patch,
  # nix/patches/pypcode-tricore.patch and nix/patches/pypcode-xtensa.patch.
  # pypcode bundles Ghidra's language sources and its own SLEIGH compiler,
  # which must do the recompiling so the .sla matches pypcode's format.  The
  # compiler comes from the wheel, so patch its ELF interpreter first; the
  # fixup phase would only do that after postInstall.
  pypcode = (addSetuptools "pypcode").overrideAttrs (old: {
    nativeBuildInputs = (old.nativeBuildInputs or [ ]) ++ [ pkgs.patch ];
    postInstall = (old.postInstall or "") + ''
      pypcode=$out/${python.sitePackages}/pypcode
      if type autoPatchelf >/dev/null 2>&1; then
        autoPatchelf $pypcode/bin
      fi

      lang=$pypcode/processors/8051/data/languages
      chmod u+w $lang $lang/8051_main.sinc $lang/8051.sla
      patch -p6 -d $lang < ${./nix/patches/ghidra-8051.patch}
      $pypcode/bin/sleigh $lang/8051.slaspec $lang/8051.sla

      # Every AVR8 variant includes the patched avr8.sinc.
      lang=$pypcode/processors/Atmel/data/languages
      chmod u+w $lang $lang/avr8.sinc $lang/avr8*.sla
      patch -p6 -d $lang < ${./nix/patches/ghidra-avr8.patch}
      for variant in avr8 avr8e avr8eind avr8xmega; do
        $pypcode/bin/sleigh $lang/$variant.slaspec $lang/$variant.sla
      done

      lang=$pypcode/processors/tricore/data/languages
      chmod u+w $lang $lang/tricore.sinc $lang/tricore.sla
      patch -p6 -d $lang < ${./nix/patches/pypcode-tricore.patch}
      $pypcode/bin/sleigh $lang/tricore.slaspec $lang/tricore.sla

      lang=$pypcode/processors/Xtensa/data/languages
      chmod u+w $lang $lang/*.sinc $lang/xtensa_le.sla $lang/xtensa_be.sla
      patch -p6 -d $lang < ${./nix/patches/pypcode-xtensa.patch}
      for e in le be; do
        $pypcode/bin/sleigh $lang/xtensa_$e.slaspec $lang/xtensa_$e.sla
      done
    '';
  });

  # unicornafl: needs the C unicorn library at build time.
  unicornafl = addNativeBuildInputs "unicornafl" [ pkgs.unicorn ];
}
