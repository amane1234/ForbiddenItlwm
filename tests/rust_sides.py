"""One side of the `#if defined(ITL_RUST)` blocks of a source: the C original or the version that calls ForbiddenCoreRust.

For the tests that pin or run text of the driver source. Only blocks opened by exactly `#if defined(ITL_RUST)` or
`#if !defined(ITL_RUST)` are resolved; every other line stays as it is, so the C side of a function is byte for byte what
the function was before its Rust version was added.
"""


def side(text, rust):
    out, stack = [], []  # of each open #if: None for others, else whether its lines are kept now
    for line in text.splitlines(keepends=True):
        directive = line.strip()
        if directive.startswith("#if"):
            ours = {"#if defined(ITL_RUST)": rust, "#if !defined(ITL_RUST)": not rust}.get(directive)
            stack.append(ours)
            if ours is not None:
                continue
        elif directive.startswith(("#else", "#elif")) and stack and stack[-1] is not None:
            assert directive.startswith("#else"), directive
            stack[-1] = not stack[-1]
            continue
        elif directive.startswith("#endif") and stack and stack.pop() is not None:
            continue
        if False not in stack:
            out.append(line)
    assert not stack
    return "".join(out)


def c_side(text):
    return side(text, False)


def rust_side(text):
    return side(text, True)
