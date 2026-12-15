# Ghidra with SmallWorld's fixes to its Intel 8051, TriCore and Xtensa
# languages.
#
# Ghidra's 8051, TriCore and Xtensa SLEIGH specifications are written for
# decompilation, and emulate some instructions wrongly; see
# nix/patches/ghidra-8051.patch, nix/patches/ghidra-tricore.patch and
# nix/patches/ghidra-xtensa.patch for the lists.  Rebuilding Ghidra from
# source to change three languages would take hours, so this derivation
# instead symlinks the stock installation, swaps in patched copies of their
# language directories, and recompiles their .sla files with Ghidra's own
# SLEIGH compiler.
#
# Ghidra finds its installation root from the canonical path of its bootstrap
# jar, Utility.jar.  Left as a symlink, that resolves back into the stock
# installation, which then loads the stock languages; so Utility.jar is
# copied as a real file to anchor the root here.  Nothing reports it if a
# future Ghidra finds its root another way: it silently loads the stock
# languages, and the first sign is the `mcs51_flags` or `xtensa_nsa`
# integration case, or a TriCore user op unit test, failing.
{
  ghidra,
  jdk,
  runCommand,
}:

runCommand "${ghidra.name}-smallworld"
  {
    inherit (ghidra) version;
    passthru = { inherit (ghidra) meta; };
  }
  ''
    cp -rs ${ghidra} $out
    find $out -type d -exec chmod u+w {} +

    root=$out/lib/ghidra
    for processor in 8051 tricore Xtensa; do
      for f in $root/Ghidra/Processors/$processor/data/languages/*; do
        if [ -L "$f" ]; then
          cp --remove-destination "$(readlink "$f")" "$f"
          chmod u+w "$f"
        fi
      done
    done

    patch -p1 -d $root < ${./patches/ghidra-8051.patch}
    patch -p1 -d $root < ${./patches/ghidra-tricore.patch}
    patch -p1 -d $root < ${./patches/ghidra-xtensa.patch}

    lang=$root/Ghidra/Processors/8051/data/languages
    rm $lang/8051.sla
    HOME=$TMPDIR JAVA_HOME=${jdk} $root/support/sleigh $lang/8051.slaspec
    test -f $lang/8051.sla

    lang=$root/Ghidra/Processors/tricore/data/languages
    rm $lang/tricore.sla
    HOME=$TMPDIR JAVA_HOME=${jdk} $root/support/sleigh $lang/tricore.slaspec
    test -f $lang/tricore.sla

    lang=$root/Ghidra/Processors/Xtensa/data/languages
    for spec in xtensa_le xtensa_be; do
      rm $lang/$spec.sla
      HOME=$TMPDIR JAVA_HOME=${jdk} $root/support/sleigh $lang/$spec.slaspec
      test -f $lang/$spec.sla
    done

    jar=$root/Ghidra/Framework/Utility/lib/Utility.jar
    cp --remove-destination "$(readlink "$jar")" "$jar"

    # Ghidra creates an empty <name>.sla.lock beside each .sla it loads, and
    # leaves it there.  As root, which CI runs as, the store's read-only modes
    # do not stop it, so it adds files to this output after the build: its NAR
    # hash no longer matches and cachix refuses to push it.  Creating the
    # locks here leaves Ghidra nothing to add.  A store where that has already
    # happened to the stock installation hands cp -rs its locks as symlinks
    # into that read-only path, so each lock is replaced by a file of our own.
    for sla in $root/Ghidra/Processors/*/data/languages/*.sla; do
      rm -f "$sla.lock"
      : > "$sla.lock"
    done
  ''
