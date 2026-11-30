#!/usr/bin/env bash
# Install auth-core's host-side pieces: the PAM stack it authenticates against,
# and the user unit that keeps the daemon up.
#
#   ./scripts/install.sh            install the PAM stack (needs root) and the unit
#   ./scripts/install.sh --unit     only the systemd user unit
#   ./scripts/install.sh --pam      only the PAM stack
#   ./scripts/install.sh --dry-run  print what would happen, change nothing
#
# The PAM stack is the one file that needs root. Without it auth-core still runs:
# `auth-core status` reports the password factor unavailable and critical is
# satisfied by a finger alone.
set -euo pipefail

HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
PAM_SOURCE=$HERE/packaging/pam.d/auth-core
UNIT_SOURCE=$HERE/packaging/systemd/auth-core.service
PAM_TARGET=/etc/pam.d/auth-core
UNIT_TARGET=${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/auth-core.service

want_pam=1
want_unit=1
dry_run=0
for arg in "$@"; do
  case $arg in
    --pam) want_unit=0 ;;
    --unit) want_pam=0 ;;
    --dry-run) dry_run=1 ;;
    -h | --help)
      sed -n '2,13p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      printf 'install.sh: unknown argument %s\n' "$arg" >&2
      exit 2
      ;;
  esac
done

run() {
  if ((dry_run)); then
    printf '  would: %s\n' "$*"
  else
    "$@"
  fi
}

if ((want_unit)); then
  printf 'auth-core: systemd user unit -> %s\n' "$UNIT_TARGET"
  run mkdir -p -- "$(dirname -- "$UNIT_TARGET")"
  run install -m 0644 -- "$UNIT_SOURCE" "$UNIT_TARGET"
  if ((!dry_run)) && command -v systemctl > /dev/null 2>&1; then
    systemctl --user daemon-reload || true
    printf '  next: systemctl --user enable --now auth-core.service\n'
  fi
fi

if ((want_pam)); then
  printf 'auth-core: PAM stack -> %s (root required)\n' "$PAM_TARGET"
  if [[ -f $PAM_TARGET ]]; then
    printf '  already installed, left untouched (remove it to reinstall)\n'
  elif ((EUID == 0)); then
    run install -m 0644 -- "$PAM_SOURCE" "$PAM_TARGET"
  else
    printf '  not root. Run exactly this, then re-check with auth-core status:\n'
    printf '    sudo install -m 0644 %s %s\n' "$PAM_SOURCE" "$PAM_TARGET"
  fi
fi

if ((!dry_run)); then
  printf '\nCheck the result with: auth-core status\n'
fi
