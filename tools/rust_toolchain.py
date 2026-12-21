"""Finds the Rust toolchain for ForbiddenCoreRust, for tools/build.py and tools/build_btleadv.py."""
import os,shutil,subprocess,sys
from pathlib import Path
RUST_TARGET='x86_64-apple-darwin'
def _missing():
    """Why the cargo/rustc on PATH can't build ForbiddenCoreRust, or None when they can."""
    if not shutil.which('cargo') or not shutil.which('rustc'):return 'cargo/rustc not found (install Rust: https://rustup.rs)'
    r=subprocess.run(['rustc','--print','target-libdir','--target',RUST_TARGET],capture_output=True,text=True)
    if r.returncode or not Path(r.stdout.strip()).is_dir():return f'Rust target {RUST_TARGET} is not installed (rustup target add {RUST_TARGET})'
    return None
def rust_missing():
    """Why ForbiddenCoreRust can't be built here, or None when it can. Tries before it gives up: rustup's own directory
    when PATH doesn't have it or has another Rust without the target (Homebrew's), then `rustup target add`. What it finds
    is put first on this process's PATH, which build-object.sh inherits."""
    why=_missing()
    if not why:return None
    path=os.environ.get('PATH','')
    cargo=Path(os.environ.get('CARGO_HOME') or Path.home()/'.cargo')/'bin'
    if (cargo/'cargo').exists():
        os.environ['PATH']=str(cargo)+os.pathsep+path
        why=_missing()
        if not why:return None
    if shutil.which('cargo') and shutil.which('rustup'):
        print(f'installing the Rust target {RUST_TARGET} (rustup target add)',file=sys.stderr)
        if subprocess.run(['rustup','target','add',RUST_TARGET]).returncode==0:why=_missing()
    if why:os.environ['PATH']=path
    return why
