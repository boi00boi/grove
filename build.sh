#!/usr/bin/env bash
# build.sh: builds Grove from source, adds it to your app menu and opens it.
#
#   ./build.sh                 check what is needed (and offer to install it), build, add to the menu, open
#   ./build.sh --no-open       the same, without opening the window
#   ./build.sh --yes           install anything missing without asking
#   ./build.sh --remove-menu   take Grove out of the app menu (your sites and settings in ~/.grove stay)
#
# Run it again after pulling new code. The window starts the new node by itself; the old one is stopped first, so your
# sites are off for a few seconds. Your sites and settings (~/.grove) are never touched.
set -euo pipefail
SELF="$(readlink -f "$0")"
cd "$(dirname "$SELF")"
ROOT="$PWD"
RUST_MIN="1.95"   # what the window's toolkit (Slint 1.19) needs

open=true; yes=false
for a in "$@"; do
  case "$a" in
    --no-open) open=false ;;
    --yes|-y) yes=true ;;
    --remove-menu)
      rm -f "$HOME/.local/share/applications/grove.desktop"
      echo "Grove is out of the app menu. Your sites and settings in ~/.grove are kept."
      exit 0 ;;
    -h|--help) sed -n '2,10p' "$SELF" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unknown option: $a (see ./build.sh --help)" >&2; exit 2 ;;
  esac
done

step() { printf '\n\033[1;32m›\033[0m %s\n' "$*"; }
note() { printf '  %s\n' "$*"; }
warn() { printf '  \033[1;33m!\033[0m %s\n' "$*"; }
fail() { printf '\n\033[1;31m✘\033[0m %s\n' "$*" >&2; exit 1; }
# Asks a yes/no question (yes by default); --yes or no terminal answers it.
ask() {
  $yes && return 0
  [ -t 0 ] || return 1
  local r; read -r -p "  $1 [Y/n] " r || return 1
  [[ -z "$r" || "$r" =~ ^[Yy] ]]
}
ver_ge() { [ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -1)" = "$2" ]; }

[ "$(uname -s)" = Linux ] || fail "Grove builds on Linux for now (this is $(uname -s))."
[ "$(id -u)" -ne 0 ] || fail "Run ./build.sh as yourself, not as root (it asks for your password only when it needs it)."

# ---- 1. System packages: a C compiler, pkg-config, and the fontconfig and xkbcommon headers ----
step "Checking the system packages the build needs…"
pm=""
for p in apt-get dnf pacman zypper; do command -v "$p" >/dev/null && { pm="$p"; break; }; done
missing=()
need() { missing+=("$1"); }
have_pc() { command -v pkg-config >/dev/null && pkg-config --exists "$1"; }
case "$pm" in
  apt-get)
    command -v cc >/dev/null || need build-essential
    command -v pkg-config >/dev/null || need pkg-config
    have_pc fontconfig || need libfontconfig-dev
    have_pc xkbcommon || need libxkbcommon-dev
    command -v curl >/dev/null || need curl
    install_cmd=(sudo apt-get install -y) ;;
  dnf)
    command -v cc >/dev/null || need gcc
    command -v c++ >/dev/null || need gcc-c++
    command -v make >/dev/null || need make
    command -v pkg-config >/dev/null || need pkgconf-pkg-config
    have_pc fontconfig || need fontconfig-devel
    have_pc xkbcommon || need libxkbcommon-devel
    command -v curl >/dev/null || need curl
    install_cmd=(sudo dnf install -y) ;;
  pacman)
    command -v cc >/dev/null || need base-devel
    command -v pkg-config >/dev/null || need pkgconf
    have_pc fontconfig || need fontconfig
    have_pc xkbcommon || need libxkbcommon
    command -v curl >/dev/null || need curl
    install_cmd=(sudo pacman -S --needed --noconfirm) ;;
  zypper)
    command -v cc >/dev/null || need gcc
    command -v c++ >/dev/null || need gcc-c++
    command -v make >/dev/null || need make
    command -v pkg-config >/dev/null || need pkg-config
    have_pc fontconfig || need fontconfig-devel
    have_pc xkbcommon || need libxkbcommon-devel
    command -v curl >/dev/null || need curl
    install_cmd=(sudo zypper install -y) ;;
  *)
    for t in cc pkg-config curl; do command -v "$t" >/dev/null || need "$t"; done
    have_pc fontconfig || need "fontconfig (development headers)"
    have_pc xkbcommon || need "xkbcommon (development headers)"
    install_cmd=() ;;
esac
if [ ${#missing[@]} -gt 0 ]; then
  note "Missing: ${missing[*]}"
  if [ ${#install_cmd[@]} -gt 0 ] && ask "Install them now (${install_cmd[*]} ${missing[*]})?"; then
    if [ "$pm" = apt-get ]; then sudo apt-get update -qq; fi
    "${install_cmd[@]}" "${missing[@]}"
  elif [ ${#install_cmd[@]} -gt 0 ]; then
    fail "Install them with:
    ${install_cmd[*]} ${missing[*]}
  then run ./build.sh again."
  else
    fail "Install those with your system's package manager, then run ./build.sh again."
  fi
else
  note "All there."
fi

# ---- 2. Rust (through rustup, so it is new enough; system packages of Rust are often too old) ----
step "Checking Rust ($RUST_MIN or newer)…"
[ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"
export PATH="$HOME/.cargo/bin:$PATH"
rust_ver() { rustc --version 2>/dev/null | awk '{print $2}'; }
if ! command -v cargo >/dev/null || ! command -v rustc >/dev/null; then
  note "Rust is not installed."
  if ask "Install it now with rustup, Rust's official installer (into ~/.cargo, no password)?"; then
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
    . "$HOME/.cargo/env"
  else
    fail "Install Rust with:
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
  then open a new terminal and run ./build.sh again."
  fi
fi
if ! ver_ge "$(rust_ver)" "$RUST_MIN"; then
  note "Rust $(rust_ver) is older than $RUST_MIN."
  if command -v rustup >/dev/null; then
    if ask "Update it now (rustup update stable)?"; then
      rustup update stable
      rustup default stable >/dev/null
    else
      fail "Update with: rustup update stable"
    fi
  else
    fail "This Rust came from your system's packages and is too old. Install rustup instead:
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
  then open a new terminal and run ./build.sh again."
  fi
fi
note "$(cargo --version)"

# ---- 3. Build ----
step "Building the node (node/ → grove-node). The first build takes a few minutes…"
(cd node && cargo build --release)
step "Building the window (app/ → grove)…"
(cd app && cargo build --release)
NODE="$ROOT/node/target/release/grove-node"
APP="$ROOT/app/target/release/grove"

# ---- 4. Stop the running Grove, so the new build is the one that runs ----
step "Stopping the running Grove (if any)…"
# Exact program names, this user's only.
pkill -x -u "$(id -u)" grove 2>/dev/null || true
stopped=false
if pkill -x -u "$(id -u)" grove-node 2>/dev/null; then stopped=true; fi
if $stopped; then
  for _ in $(seq 20); do pgrep -x -u "$(id -u)" grove-node >/dev/null || break; sleep 0.5; done
  note "Stopped."
else
  note "Nothing was running."
fi

# ---- 5. Ports 80 and 443 ----
# A rebuilt program loses its permission to use ports below 1024: 443 for HTTPS, 80 when Grove takes it for .d/.dec names,
# and its .d/.dec name server's port. Asked only when you set those up in the window.
has() { for f in "$@"; do [ -f "$f" ] && return 0; done; return 1; }
GETCAP="$(command -v getcap || echo /usr/sbin/getcap)"
if has /usr/local/share/ca-certificates/grove.crt /etc/pki/ca-trust/source/anchors/grove.crt \
       /etc/ca-certificates/trust-source/anchors/grove.crt /etc/systemd/resolved.conf.d/grove.conf \
   && ! "$GETCAP" "$NODE" 2>/dev/null | grep -q cap_net_bind_service; then
  step "The rebuilt node needs its permission for ports 80, 443 and its name server back (your password):"
  chmod 0700 "$NODE"
  if ! sudo setcap cap_net_bind_service=+ep "$NODE"; then
    note "Not given. Press Set up HTTPS (or Set up names) in the window to give it."
  fi
fi

# ---- 6. Things the window uses when you press a button (optional) ----
for t in pkexec:"Set up names and Set up HTTPS (polkit)" zenity:"choosing where to save a backup" xdg-open:"opening sites in your browser"; do
  command -v "${t%%:*}" >/dev/null || warn "No ${t%%:*}: needed for ${t#*:}."
done
if ! (exec 3<>/dev/tcp/127.0.0.1/9050) 2>/dev/null && ! (exec 3<>/dev/tcp/127.0.0.1/9150) 2>/dev/null; then
  note "Optional: Tor is not running. Privacy's private mode needs it (for example: sudo apt install tor)."
fi

# ---- 7. App menu ----
mkdir -p "$HOME/.local/share/applications"
# The desktop file's Exec line: % doubled, and \ " ` $ escaped, so any folder name works.
exec_path="$(printf '%s' "$APP" | sed -e 's/%/%%/g' -e 's/[\\"`$]/\\&/g')"
cat > "$HOME/.local/share/applications/grove.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=Grove
GenericName=Decentralized Internet
Comment=Host your own sites from your computer and open others' .d and .dec sites
Exec="$exec_path"
Icon=$ROOT/brand/grove-logo.svg
Terminal=false
Categories=Network;
StartupWMClass=grove
EOF
if command -v update-desktop-database >/dev/null; then update-desktop-database -q "$HOME/.local/share/applications" 2>/dev/null || true; fi

printf '\n\033[1;32m✔\033[0m Built: %s (%s) and %s (%s). Grove is in your app menu.\n' \
  "node/target/release/grove-node" "$(du -h "$NODE" | cut -f1)" "app/target/release/grove" "$(du -h "$APP" | cut -f1)"
if $open; then
  note "Opening Grove…"
  nohup "$APP" >/dev/null 2>&1 &
  disown
fi
