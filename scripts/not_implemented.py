"""Fail clearly when a Makefile target belongs to a milestone that is not built yet."""

import sys


def main() -> int:
    target, milestone = sys.argv[1:3]
    print(f"'make {target}' is not implemented yet (planned for {milestone}).", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
