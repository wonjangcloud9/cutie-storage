#!/usr/bin/env python3
"""Hand off a writer grant between stopped instances on one Unix host."""

import argparse
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys


def name(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", value):
        raise ValueError("invalid writer name")
    return value


@contextmanager
def exclusive(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield fd
    finally:
        os.close(fd)


def read(fd):
    grant = os.open("writer.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    with os.fdopen(grant, "rb") as handle:
        meta = os.fstat(handle.fileno())
        if not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1:
            raise ValueError("unexpected grant file")
        raw = handle.read(257)
    if len(raw) > 256:
        raise ValueError("invalid grant")
    state = json.loads(raw)
    if not isinstance(state, dict) or state.keys() != {"writer", "generation"}:
        raise ValueError("invalid grant")
    name(state["writer"])
    if type(state["generation"]) is not int or not 1 <= state["generation"] < 2**64:
        raise ValueError("invalid generation")
    if raw != encode(state):
        raise ValueError("unexpected grant encoding")
    return state


def encode(state):
    return (json.dumps(state, sort_keys=True) + "\n").encode()


def publish(fd, state):
    temp = ".grant-" + secrets.token_hex(16)
    out = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=fd)
    with os.fdopen(out, "wb") as handle:
        handle.write(encode(state))
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temp, "writer.json", src_dir_fd=fd, dst_dir_fd=fd)
    os.fsync(fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    modes = parser.add_subparsers(dest="action", required=True)
    modes.add_parser("init").add_argument("writer", type=name)
    modes.add_parser("check")
    switch = modes.add_parser("transfer")
    switch.add_argument("current", type=name)
    switch.add_argument("generation", type=int)
    switch.add_argument("next_writer", type=name)
    args = parser.parse_args()
    directory = args.directory
    if not directory.is_absolute():
        raise ValueError("absolute directory required")
    if args.action == "init":
        directory.mkdir(mode=0o700)
        parent = os.open(directory.parent, os.O_DIRECTORY | os.O_RDONLY)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
    with exclusive(directory) as fd:
        if args.action == "init":
            state = dict(writer=args.writer, generation=1)
            publish(fd, state)
        else:
            state = read(fd)
            if args.action == "transfer":
                if state != dict(writer=args.current, generation=args.generation):
                    raise ValueError("stale writer or generation")
                if args.generation >= 2**64 - 1 or args.next_writer == args.current:
                    raise ValueError("expected a different writer and an available generation")
                state = dict(writer=args.next_writer, generation=args.generation + 1)
                publish(fd, state)
        print(json.dumps(state, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except BlockingIOError:
        sys.exit("writer guard busy")
    except (OSError, ValueError) as error:
        sys.exit(f"writer guard refused operation ({type(error).__name__})")
