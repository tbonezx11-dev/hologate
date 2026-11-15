#!/usr/bin/env python3
"""Run a command in a pseudo-terminal and answer its prompts.

Test helper: usage  pty-answer.py <answer> <command> [args...]
Sends <answer> each time the output ends with a "[y/N] " prompt, and prints
everything the command wrote. Lets a test drive the approval CLI the way a
person at a terminal would.
"""
import os
import pty
import sys

answer, argv = sys.argv[1], sys.argv[2:]
pid, fd = pty.fork()
if pid == 0:
    os.execvp(argv[0], argv)

seen = b""
pending = b""
while True:
    try:
        chunk = os.read(fd, 4096)
    except OSError:
        break
    if not chunk:
        break
    seen += chunk
    pending += chunk
    if pending.rstrip(b" ").endswith(b"[y/N]"):
        os.write(fd, (answer + "\n").encode())
        pending = b""
_, status = os.waitpid(pid, 0)
sys.stdout.write(seen.decode(errors="replace"))
sys.exit(os.waitstatus_to_exitcode(status))
