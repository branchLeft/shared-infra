#!/usr/bin/python3 -I
"""TEST STAND-IN, not docker.

See docker_standin.comments.md, block 1.
"""

import sys
from pathlib import Path

STATE = Path("/var/lib/compose_stack_standin")


def main(argv: list[str]) -> int:
    padded = f" {' '.join(argv)} "
    log = "dryrun.log" if " --dry-run " in padded else "argv.log"
    with (STATE / log).open("a", encoding="utf-8") as handle:
        handle.write(" ".join(argv) + "\n")

    if " compose version " in padded:
        version_file = STATE / "compose_version"
        version = "v2.40.3"
        if version_file.exists():
            version = version_file.read_text(encoding="utf-8").rstrip("\n")
        print(f'{{"version":"{version}"}}')
    elif " version " in padded:
        print('{"Client":{"Version":"28.0.0"}}')
    elif " config " in padded:
        if (STATE / "config_fails").exists():
            sys.stderr.write("invalid compose file\n")
            return 1
    elif " up " in padded:
        if log == "argv.log" and (STATE / "up_fails").exists():
            sys.stderr.write("stand-in: the image could not be pulled\n")
            return 1
        sys.stderr.write('{"id":"Container stand-in-app-1","status":"Working","text":"Recreate"}\n')
        sys.stderr.write('{"id":"Container stand-in-app-1","status":"Done","text":"Recreated"}\n')
    elif " ps " in padded:
        try:
            sys.stdout.write((STATE / "ps.json").read_text(encoding="utf-8"))
        except OSError as error:
            sys.stderr.write(f"cat: {error.filename}: No such file or directory\n")
            return 1
    elif " images " in padded:
        print("[]")
    else:
        sys.stderr.write("stand-in: call not expected\n")
        return 64
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
