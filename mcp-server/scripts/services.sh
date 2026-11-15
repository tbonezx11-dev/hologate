#!/bin/sh
# Run the HoloGate conductor and the mock travel site in the background,
# detached from the terminal (and from Claude Desktop) that started them, so
# they keep running when that app is quit.
#
#   sh scripts/services.sh start | stop | status
#
# Logs go to <repo>/.run/logs/. Needs Nix on PATH (the conductor runs inside
# the project's dev shell).
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
LOGS="$REPO/.run/logs"
ADMIN_PORT="${HOLOGATE_ADMIN_PORT:-4480}"
APP_PORT="${HOLOGATE_APP_PORT:-4481}"
SITE_PORT="${MOCK_SITE_PORT:-4580}"

listening() { lsof -nP -iTCP:"$1" -sTCP:LISTEN >/dev/null 2>&1; }
pid_on() { lsof -nP -t -iTCP:"$1" -sTCP:LISTEN 2>/dev/null | head -1; }

# Start a command in its own session, with no controlling terminal.
detach() {
  log="$1"; shift
  perl -MPOSIX -e 'exit if fork; POSIX::setsid(); exit if fork; open(STDIN, "<", "/dev/null"); open(STDOUT, ">>", $ENV{HG_LOG}); open(STDERR, ">&", \*STDOUT); exec @ARGV or die "exec: $!";' "$@" &
  HG_LOG="$log" wait $! 2>/dev/null || true
}

wait_for() {
  port="$1"; name="$2"; n=0
  while ! listening "$port"; do
    n=$((n + 1))
    if [ "$n" -gt 90 ]; then echo "$name did not start. See $LOGS."; exit 1; fi
    sleep 1
  done
  echo "$name is running (port $port)."
}

case "${1:-status}" in
  start)
    mkdir -p "$LOGS"
    cd "$REPO"
    if listening "$APP_PORT"; then
      echo "Conductor already running (port $APP_PORT)."
    else
      HG_LOG="$LOGS/conductor.log" detach "$LOGS/conductor.log" nix develop --accept-flake-config -c npm run conductor --prefix mcp-server
      wait_for "$APP_PORT" "Conductor"
    fi
    if listening "$SITE_PORT"; then
      echo "Mock travel site already running (port $SITE_PORT)."
    else
      HG_LOG="$LOGS/mock-site.log" detach "$LOGS/mock-site.log" nix develop --accept-flake-config -c env MOCK_SITE_LOG="$REPO/output/claude-desktop/site-received.jsonl" npm run mock-site --prefix mcp-server
      wait_for "$SITE_PORT" "Mock travel site"
    fi
    ;;
  stop)
    for port in "$SITE_PORT" "$APP_PORT" "$ADMIN_PORT"; do
      pid="$(pid_on "$port")"
      [ -n "$pid" ] && kill "$pid" 2>/dev/null || true
    done
    pkill -f "mcp-server/scripts/conductor.mjs\|scripts/conductor.mjs" 2>/dev/null || true
    sleep 1
    echo "Stopped."
    ;;
  status)
    listening "$APP_PORT" && echo "Conductor: running (admin $ADMIN_PORT, app $APP_PORT)" || echo "Conductor: not running"
    listening "$SITE_PORT" && echo "Mock travel site: running (http://127.0.0.1:$SITE_PORT)" || echo "Mock travel site: not running"
    ;;
  *)
    echo "usage: services.sh start|stop|status"; exit 2 ;;
esac
