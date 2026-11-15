#!/usr/bin/env python3
"""Add or remove the HoloGate MCP server in Claude Desktop's config.

    claude-desktop-config.py status
    claude-desktop-config.py add [--wait]
    claude-desktop-config.py remove [--wait]

Claude Desktop keeps its config in memory and writes it back when it quits,
so an edit made while the app is running is lost. This script therefore
refuses to edit while the app is running. With --wait it goes to the
background, waits for the app to quit (up to 10 minutes), then edits. The
result is written to output/claude-desktop/config-install.log.

A backup of the config is saved next to it before any change.
"""
import json
import os
import shutil
import subprocess
import sys
import time

CONFIG = os.path.expanduser("~/Library/Application Support/Claude/claude_desktop_config.json")
APP_BINARY = "/Applications/Claude.app/Contents/MacOS/Claude"
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
SERVER = os.path.join(REPO, "mcp-server", "src", "server.mjs")
OUT_DIR = os.path.join(REPO, "output", "claude-desktop")
LOG = os.path.join(OUT_DIR, "config-install.log")
NAME = "hologate"


def app_running():
    out = subprocess.run(["ps", "-axo", "comm="], capture_output=True, text=True).stdout
    return any(line.strip() == APP_BINARY for line in out.splitlines())


def find_node():
    """The Node binary to launch the server with: $HOLOGATE_NODE, else `node` on PATH."""
    node = os.environ.get("HOLOGATE_NODE") or shutil.which("node")
    if not node:
        sys.exit("No node found. Run inside `nix develop`, or set HOLOGATE_NODE to an absolute path.")
    return os.path.realpath(node)


def load():
    with open(CONFIG) as f:
        return json.load(f)


def save(config):
    backup = CONFIG + ".before-hologate-" + time.strftime("%Y%m%d-%H%M%S")
    shutil.copy2(CONFIG, backup)
    tmp = CONFIG + ".tmp"
    with open(tmp, "w") as f:
        json.dump(config, f, indent=2)
        f.write("\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, CONFIG)
    return backup


def log(message):
    os.makedirs(OUT_DIR, exist_ok=True)
    line = time.strftime("%Y-%m-%d %H:%M:%S ") + message
    with open(LOG, "a") as f:
        f.write(line + "\n")
    print(line)


def apply(action, node):
    config = load()
    servers = config.setdefault("mcpServers", {})
    if action == "add":
        servers[NAME] = {
            "command": node,
            "args": [SERVER],
            "env": {"HOLOGATE_TRAFFIC_LOG": os.path.join(OUT_DIR, "mcp-traffic.jsonl")},
        }
    else:
        servers.pop(NAME, None)
    backup = save(config)
    log(f"{action}: done. Backup saved as {os.path.basename(backup)}.")


def main():
    args = sys.argv[1:]
    action = args[0] if args else "status"
    wait = "--wait" in args
    if action == "status":
        present = NAME in load().get("mcpServers", {})
        print(f"HoloGate entry in Claude Desktop config: {'present' if present else 'absent'}")
        print(f"Claude Desktop running: {'yes' if app_running() else 'no'}")
        return
    if action not in ("add", "remove"):
        sys.exit(__doc__)
    node = find_node() if action == "add" else None

    if not app_running():
        apply(action, node)
        return
    if not wait:
        sys.exit("Claude Desktop is running and would overwrite the change when it quits.\n"
                 "Quit it first, or pass --wait to make the change as soon as it quits.")

    # Go to the background, detached from whatever started us (which may be
    # Claude Desktop itself), and wait for the app to quit.
    if os.fork() > 0:
        print(f"Waiting in the background for Claude Desktop to quit, then will {action} the entry.")
        return
    os.setsid()
    if os.fork() > 0:
        os._exit(0)
    devnull = os.open(os.devnull, os.O_RDWR)
    for fd in (0, 1, 2):
        os.dup2(devnull, fd)
    deadline = time.time() + 600
    while app_running():
        if time.time() > deadline:
            log(f"{action}: gave up after 10 minutes; Claude Desktop was still running. Nothing changed.")
            os._exit(1)
        time.sleep(0.5)
    time.sleep(1.5)  # let the app finish writing its own config
    try:
        apply(action, node)
    except Exception as e:  # noqa: BLE001 - report anything to the log
        log(f"{action}: failed: {e}")
        os._exit(1)
    os._exit(0)


if __name__ == "__main__":
    main()
