#!/bin/sh
# Builds target/obj/itl_core.o: one object with the itl_* functions of src/driver/itl_core.h and nothing
# else, the file to link into ForbiddenItlwm.kext.
#
#   ./build-object.sh                              # for the host (tests)
#   TARGET=x86_64-apple-darwin ./build-object.sh   # for the kext (needs: rustup target add x86_64-apple-darwin)
#   OUT=path ./build-object.sh                     # write the object there
#
# It fails if the object needs a symbol the kernel does not export: the compiler may call the memory
# functions below (they are in libkern); anything else (panic, unwinding, formatting, 128-bit division, ...)
# means a code change pulled in the Rust runtime.
# It fails as well if anything in the object can still panic: there is nothing to do about a panic in the kernel. Then
# an index, a slice range or a copy is not proven to be in bounds; use get(), first_chunk() or split_at_checked().
set -eu
cd "$(dirname "$0")"
out=${OUT:-target/obj/itl_core.o}
mkdir -p "$(dirname "$out")"
rm -f "$out"
# cargo does not run rustc again for an unchanged crate, and then no object is written
touch src/lib.rs
# no-redzone: kernel code must not use the red zone below the stack pointer (clang -mkernel does the same)
cargo rustc --release --lib --crate-type=staticlib ${TARGET:+--target "$TARGET"} -- \
    -C lto=fat -C embed-bitcode=yes -C no-redzone=yes --emit=obj="$out"
undefined=$(nm -u "$out" | awk '{print $NF}' | sort -u)
echo "undefined symbols: $(echo $undefined | tr '\n' ' ')"
for symbol in $undefined; do
    case $symbol in
        memset|memcpy|memmove|memcmp|bcmp|___bzero|_memset|_memcpy|_memmove|_memcmp|_bcmp|_bzero|___bzero) ;;
        *) echo "unexpected undefined symbol: $symbol" >&2; exit 1 ;;
    esac
done
symbols=$(nm "$out") # stops here when nm can't read the object
if echo "$symbols" | grep panicking >&2; then
    echo "the object has code that can panic" >&2
    exit 1
fi
echo "exported symbols: $(nm -g --defined-only "$out" | awk '{print $NF}' | sort | tr '\n' ' ')"
