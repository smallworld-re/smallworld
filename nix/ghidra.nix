# Ghidra with SmallWorld's fixes to its Intel 8051 and AVR8 languages.
#
# Ghidra's 8051 and AVR8 SLEIGH specifications are written for decompilation,
# and emulate some instructions wrongly; see nix/patches/ghidra-8051.patch and
# nix/patches/ghidra-avr8.patch for the lists.  Rebuilding Ghidra from source
# to change two languages would take hours, so this derivation instead
# symlinks the stock installation, swaps in patched copies of the language
# directories, and recompiles their .sla files with Ghidra's own SLEIGH
# compiler.
#
# Ghidra finds its installation root from the canonical path of its bootstrap
# jar, Utility.jar.  Left as a symlink, that resolves back into the stock
# installation, which then loads the stock 8051 language; so Utility.jar is
# copied as a real file to anchor the root here.  Nothing reports it if a
# future Ghidra finds its root another way: it silently loads the stock
# languages, and the first sign is the `mcs51_flags` or `avr8_isa`
# integration case failing.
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

    # Replace a language directory's symlinks with copies it can patch.
    unlink_languages() {
      for f in $1/*; do
        if [ -L "$f" ]; then
          cp --remove-destination "$(readlink "$f")" "$f"
          chmod u+w "$f"
        fi
      done
    }

    compile() {
      rm $1.sla
      HOME=$TMPDIR JAVA_HOME=${jdk} $root/support/sleigh $1.slaspec
      test -f $1.sla
    }

    lang=$root/Ghidra/Processors/8051/data/languages
    unlink_languages $lang
    patch -p1 -d $root < ${./patches/ghidra-8051.patch}
    compile $lang/8051

    # Every AVR8 variant includes the patched avr8.sinc.
    lang=$root/Ghidra/Processors/Atmel/data/languages
    unlink_languages $lang
    patch -p1 -d $root < ${./patches/ghidra-avr8.patch}
    for variant in avr8 avr8e avr8eind avr8xmega; do
      compile $lang/$variant
    done

    jar=$root/Ghidra/Framework/Utility/lib/Utility.jar
    cp --remove-destination "$(readlink "$jar")" "$jar"
  ''
