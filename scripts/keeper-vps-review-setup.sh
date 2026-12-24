#!/usr/bin/env bash
# keeper-vps-review-setup.sh -- let the scitex.ai console reach the keeper.
#
# Run once, as root, on the keeper VPS console, AFTER the keeper runs a
# scitex-security that has `secret relay-review` (docs/keeper-web-approval.md):
#
#     sudo bash /root/kr.sh --dry-run /root/hub-review.pub ADDR https://scitex.ai/security/keeper/review/
#     sudo bash /root/kr.sh           /root/hub-review.pub ADDR https://scitex.ai/security/keeper/review/
#
# ADDR is the address scitex.ai connects FROM (its egress IPv4/IPv6, or CIDR).
# The public key file holds ONE ssh-ed25519 line: the review key made on the
# scitex.ai host (its private half never leaves that host).
#
# What it does, each step checked before the next, stopping at the first
# failure with the reason (ABORT: ...):
#   1. checks: root, the keeper of keeper-vps-bootstrap.sh is here, its
#      scitex-security has relay-review, the inputs are well formed
#   2. account USER (default gr-hub): locked, group scitex-grants-sock only,
#      a shell only so sshd can run its forced command
#   3. its key, in /etc/ssh/authorized_keys.d/USER:
#      restrict,from="ADDR",command="<venv>/scitex-security secret relay-review --socket S" ssh-ed25519 ...
#   4. sshd: USER added to AllowUsers, and a Match User block (ForceCommand,
#      no forwarding of any kind, no tty); `sshd -t` and `sshd -T` must
#      agree, otherwise the old file is put back
#   5. firewalld: SSH (22/tcp) from ADDR only; nothing open to everyone
#   6. keeper config: secret_grants.review_users += USER,
#      channel_options.approve_url = URL (the question mail becomes a notice
#      with the link; mail_replies then defaults to false, so a mail reply
#      can no longer approve). Checked by `serve-grants --dry-run`; a failure
#      puts the old config back
#   7. restart the keeper; then a real review.pending through relay-review
#      as USER must answer ok (the restart reads the account's uid)
#
# --dry-run runs every read-only check and prints every change; it changes
# nothing. Running it again after a success changes nothing and re-verifies.
# It prints public values only (key fingerprints); the config holds no secret.
set -euo pipefail
umask 077

# Same layout as keeper-vps-bootstrap.sh.
KEEPER_USER=scitex-grants
SOCK_GROUP=scitex-grants-sock
KEEPER_HOME=/var/lib/scitex-grants
CLIENT_HOMES=/var/lib/grants-clients
VENV=/opt/scitex-grants/venv
SOCKET=/run/scitex-grants/keeper.sock
CLI="$VENV/bin/scitex-security"
KEYS_DIR=/etc/ssh/authorized_keys.d
SSHD_CONF=/etc/ssh/sshd_config.d/10-scitex-keeper.conf
KEEPER_CONF="$KEEPER_HOME/.scitex/security/config.yaml"
UNIT=scitex-security-grants

say() { printf '\n== %s\n' "$*"; }
die() { printf 'ABORT: %s\n' "$*" >&2; exit 1; }
usage() {
    cat <<'USAGE'
usage: keeper-vps-review-setup.sh [--dry-run] [--user NAME] PUBKEY_FILE SOURCE_ADDR APPROVE_URL

  PUBKEY_FILE  one ssh-ed25519 public key line (the scitex.ai review key)
  SOURCE_ADDR  the address scitex.ai connects from (IPv4/IPv6, optional /prefix)
  APPROVE_URL  https:// URL of the review page, e.g.
               https://scitex.ai/security/keeper/review/
  --user NAME  the review account (default gr-hub)
  --dry-run    check and print every change; change nothing
USAGE
}

# ------------------------------------------------------------------- arguments
DRY=0
USER_NAME=gr-hub
args=()
while (($#)); do
    case "$1" in
        --dry-run) DRY=1 ;;
        --user)
            (($# >= 2)) || { usage >&2; exit 2; }
            USER_NAME=$2
            shift
            ;;
        -h | --help) usage; exit 0 ;;
        --*) printf 'unknown option: %s\n' "$1" >&2; usage >&2; exit 2 ;;
        *) args+=("$1") ;;
    esac
    shift
done
((${#args[@]} == 3)) || { usage >&2; exit 2; }
PUBKEY_FILE=${args[0]}
SOURCE_ADDR=${args[1]}
APPROVE_URL=${args[2]}

bad() { printf 'ABORT: %s\n' "$*" >&2; exit 2; }
[[ $USER_NAME =~ ^[a-z][a-z0-9-]{0,30}$ ]] || bad "--user: lower-case letters, digits and -"
[[ $USER_NAME != gc-* ]] || bad "--user: gc-* names are fleet relay accounts"
[[ $SOURCE_ADDR =~ ^[0-9a-fA-F:.]+(/[0-9]{1,3})?$ && $SOURCE_ADDR =~ [.:] ]] \
    || bad "SOURCE_ADDR: one IPv4/IPv6 address, optionally /prefix (got '$SOURCE_ADDR')"
[[ ${SOURCE_ADDR#*/} != 0 && $SOURCE_ADDR != 0.0.0.0* && $SOURCE_ADDR != ::/* ]] \
    || bad "SOURCE_ADDR: not every address; give scitex.ai's own"
# The keeper's own rule for approve_url (_grant_mail.py).
url_re='^https://[^[:space:]<>"'"'"']+$'
[[ $APPROVE_URL =~ $url_re ]] || bad "APPROVE_URL: an https:// URL without spaces, quotes or <>"
[[ -f $PUBKEY_FILE && -r $PUBKEY_FILE ]] || bad "PUBKEY_FILE: $PUBKEY_FILE is not a readable file"
key_lines=$(grep -Evc '^\s*(#|$)' "$PUBKEY_FILE" || true)
[[ $key_lines == 1 ]] || bad "PUBKEY_FILE: exactly one key line, found $key_lines"
read -r key_type key_b64 _comment < <(grep -Ev '^\s*(#|$)' "$PUBKEY_FILE")
[[ $key_type == ssh-ed25519 && $key_b64 =~ ^AAAAC3NzaC1lZDI1NTE5[A-Za-z0-9+/]+=*$ ]] \
    || bad "PUBKEY_FILE: an ssh-ed25519 public key (the keeper's sshd accepts only those)"
# Only the type and the key go on the line: a comment is free text.
KEY="$key_type $key_b64"
FORCED="$CLI secret relay-review --socket $SOCKET"
KEY_LINE="restrict,from=\"$SOURCE_ADDR\",command=\"$FORCED\" $KEY"
FAMILY=ipv4
[[ $SOURCE_ADDR == *:* ]] && FAMILY=ipv6
RULE="rule family=\"$FAMILY\" source address=\"$SOURCE_ADDR\" port port=\"22\" protocol=\"tcp\" accept"
BEGIN="# BEGIN keeper-review-setup $USER_NAME"
END="# END keeper-review-setup $USER_NAME"

# ---------------------------------------------------------------- pre-checks
[[ $EUID -eq 0 ]] || die "run with sudo"
cd / # the keeper account cannot enter the operator's home
for f in "$CLI" "$VENV/bin/python"; do [[ -x $f ]] || die "$f is missing: is this the keeper VPS?"; done
[[ -f $KEEPER_CONF ]] || die "$KEEPER_CONF is missing: is this the keeper VPS?"
[[ -f $SSHD_CONF ]] || die "$SSHD_CONF is missing (written by keeper-vps-bootstrap.sh)"
getent group "$SOCK_GROUP" >/dev/null || die "group $SOCK_GROUP is missing"
id "$KEEPER_USER" >/dev/null 2>&1 || die "account $KEEPER_USER is missing"
systemctl cat "$UNIT" >/dev/null 2>&1 || die "unit $UNIT is missing"
"$CLI" secret relay-review --help >/dev/null 2>&1 \
    || die "this keeper's scitex-security has no 'secret relay-review': upgrade it first (keeper-vps-upgrade.sh)"
fpr=$(ssh-keygen -lf /dev/stdin <<<"$KEY" | awk '{print $2}') || die "ssh-keygen cannot read the key"
[[ -n $fpr ]] || die "ssh-keygen cannot read the key"
grep -Eq '^\s*Include\s+/etc/ssh/sshd_config\.d/' /etc/ssh/sshd_config \
    || die "/etc/ssh/sshd_config does not include sshd_config.d"
grep -Eq '^AllowUsers ' "$SSHD_CONF" || die "$SSHD_CONF has no AllowUsers line"
systemctl is-active --quiet firewalld || die "firewalld is not running"
version=$("$VENV/bin/python" -c 'import importlib.metadata as m; print(m.version("scitex-security"))')
proto=$("$VENV/bin/python" -c 'from scitex_security.secret._grant_broker import PROTOCOL_VERSION as v; print(v)')

say "what is about to be set up (compare before you answer)"
echo "keeper: scitex-security $version ($(systemctl is-active "$UNIT"))"
echo "review account: $USER_NAME"
echo "its key: $fpr (compare with ssh-keygen -lf on the scitex.ai host)"
echo "SSH allowed from: $SOURCE_ADDR"
echo "forced command: $FORCED"
echo "approve URL in the notice mail: $APPROVE_URL"
((DRY)) && echo "DRY RUN: nothing will be changed"
if ((!DRY)) && [[ -t 0 ]]; then
    read -r -p "Is all of this what you were told to expect? Type yes to continue: " same
    [[ $same == yes ]] || die "stopped; nothing was changed"
fi

# Run a change, or show it in a dry run.
act() {
    if ((DRY)); then
        printf 'would run: %s\n' "$*"
    else
        "$@"
    fi
}

# ------------------------------------------------------------------- account
say "account $USER_NAME"
if id "$USER_NAME" >/dev/null 2>&1; then
    echo "exists; checking it"
else
    act useradd --system --gid "$SOCK_GROUP" --home-dir "$CLIENT_HOMES/$USER_NAME" \
        --create-home --shell /bin/sh "$USER_NAME"
    act usermod -L "$USER_NAME"
    act chmod 700 "$CLIENT_HOMES/$USER_NAME"
fi
if ((!DRY)) || id "$USER_NAME" >/dev/null 2>&1; then
    [[ $(id -gn "$USER_NAME") == "$SOCK_GROUP" ]] || die "$USER_NAME's group is not $SOCK_GROUP"
    [[ $(id -Gn "$USER_NAME") == "$SOCK_GROUP" ]] || die "$USER_NAME is in other groups: $(id -Gn "$USER_NAME")"
    [[ $(id -u "$USER_NAME") != 0 ]] || die "$USER_NAME is uid 0"
    [[ $(getent shadow "$USER_NAME" | cut -d: -f2) == '!'* ]] || die "$USER_NAME's password is not locked"
    [[ $USER_NAME != "$KEEPER_USER" ]] || die "the review account cannot be the keeper"
    echo "ok: $(id "$USER_NAME"), password locked"
fi

# ----------------------------------------------------------------------- key
say "key: $KEYS_DIR/$USER_NAME"
if ((DRY)); then
    echo "would write: $KEY_LINE"
else
    install -d -m 755 "$KEYS_DIR"
    printf '%s\n' "$KEY_LINE" >"$KEYS_DIR/$USER_NAME"
    chown root:root "$KEYS_DIR/$USER_NAME"
    chmod 644 "$KEYS_DIR/$USER_NAME"
    [[ $(cat "$KEYS_DIR/$USER_NAME") == "$KEY_LINE" ]] || die "$KEYS_DIR/$USER_NAME is not the one expected line"
    echo "ok: one line, from=\"$SOURCE_ADDR\", forced relay-review"
fi

# ---------------------------------------------------------------------- sshd
say "sshd: $USER_NAME may log in, only to the forced command"
block=$(
    cat <<SSHD
$BEGIN
Match User $USER_NAME
    AuthorizedKeysFile $KEYS_DIR/$USER_NAME
    ForceCommand $FORCED
    DisableForwarding yes
    AllowStreamLocalForwarding no
    AllowTcpForwarding no
    AllowAgentForwarding no
    X11Forwarding no
    PermitTunnel no
    PermitTTY no
    PermitUserRC no
$END
SSHD
)
# The bootstrap's file ends in Match blocks, so ours is appended last (a
# Match block runs to the next Match or the end of the file). A block from
# an earlier run is taken out first, so a second run leaves one block.
new_conf=$(mktemp)
trap 'rm -f "$new_conf"' EXIT
sed "/^$BEGIN\$/,/^$END\$/d" "$SSHD_CONF" \
    | awk -v u="$USER_NAME" '/^AllowUsers /{ found=0; for (i=2; i<=NF; i++) if ($i==u) found=1; if (!found) $0 = $0 " " u } { print }' \
        >"$new_conf"
printf '%s\n' "$block" >>"$new_conf"
if cmp -s "$new_conf" "$SSHD_CONF"; then
    echo "already in place"
elif ((DRY)); then
    echo "would change $SSHD_CONF:"
    diff -u "$SSHD_CONF" "$new_conf" || true
else
    cp -p "$SSHD_CONF" "$SSHD_CONF.prev-review"
    install -m 600 -o root -g root "$new_conf" "$SSHD_CONF"
    if ! sshd -t; then
        install -m 600 -o root -g root "$SSHD_CONF.prev-review" "$SSHD_CONF"
        die "sshd refused the new configuration; the old file is back, nothing was reloaded"
    fi
fi
if ((!DRY)); then
    effective=$(sshd -T -C "user=$USER_NAME,host=x,addr=${SOURCE_ADDR%%/*}")
    for want in "forcecommand $FORCED" "allowstreamlocalforwarding no" "allowtcpforwarding no" \
        "permittty no" "x11forwarding no" "disableforwarding yes" "permittunnel no" \
        "authorizedkeysfile $KEYS_DIR/$USER_NAME"; do
        grep -qixF "$want" <<<"$effective" || {
            install -m 600 -o root -g root "$SSHD_CONF.prev-review" "$SSHD_CONF"
            die "sshd does not apply '$want' to $USER_NAME; the old file is back"
        }
    done
    grep -Eqi "^allowusers( .*)? $USER_NAME( |\$)" <<<"$effective" \
        || grep -qix "allowusers $USER_NAME" <<<"$effective" \
        || die "sshd does not list $USER_NAME in AllowUsers"
    selinux=$(getenforce 2>/dev/null || echo absent)
    [[ $selinux == Disabled || $selinux == absent ]] || restorecon -F "$KEYS_DIR/$USER_NAME" "$SSHD_CONF"
    systemctl reload sshd || die "sshd did not reload"
    echo "ok: sshd forces relay-review for $USER_NAME, no forwarding, no tty"
fi

# ------------------------------------------------------------------ firewall
say "firewall: SSH from $SOURCE_ADDR"
if firewall-cmd --permanent --zone=public --query-rich-rule="$RULE" >/dev/null 2>&1; then
    echo "already allowed (permanent)"
else
    act firewall-cmd --permanent --zone=public --add-rich-rule="$RULE"
fi
act firewall-cmd --reload
if ((!DRY)); then
    firewall-cmd --zone=public --query-rich-rule="$RULE" >/dev/null || die "the firewall rule is not active"
    firewall-cmd --permanent --zone=public --query-rich-rule="$RULE" >/dev/null || die "the firewall rule is not permanent"
fi
open_to_all="$(firewall-cmd --zone=public --list-services) $(firewall-cmd --zone=public --list-ports)"
[[ -z ${open_to_all// /} ]] || die "the public zone allows to everyone: $open_to_all"
echo "rich rules now:"
firewall-cmd --zone=public --list-rich-rules

# -------------------------------------------------------------- keeper config
say "keeper config: review_users and approve_url"
# Edited with the keeper's own Python and PyYAML; the file holds no secret.
# exit 3 = nothing to change.
edit_config() { # $1 = 1 to write
    "$VENV/bin/python" -I - "$KEEPER_CONF" "$USER_NAME" "$APPROVE_URL" "$1" <<'PY'
import os, sys, tempfile
import yaml

path, user, url, write = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4] == "1"
with open(path, encoding="utf-8") as fh:
    data = yaml.safe_load(fh) or {}
sec = data.setdefault("secret_grants", {})
for key in ("relay_users", "admin_users"):
    if user in (sec.get(key) or []):
        sys.exit(f"ABORT: {user} is in secret_grants.{key}; a review account must be neither")
review = list(sec.get("review_users") or [])
options = sec.get("channel_options")
if not isinstance(options, dict):
    sys.exit("ABORT: secret_grants.channel_options is not a mapping (no mail channel?)")
changes = []
if user not in review:
    review.append(user)
    changes.append(f"review_users: + {user} -> {review}")
if options.get("approve_url") != url:
    changes.append(f"channel_options.approve_url: {options.get('approve_url') or '(unset)'} -> {url}")
    options["approve_url"] = url
if "mail_replies" in options:
    print(f"note: channel_options.mail_replies is set to {options['mail_replies']!r}")
sec["review_users"] = review
for line in changes:
    print(("set " if write else "would set ") + line)
if not changes:
    print("already set")
    sys.exit(3)
if not write:
    sys.exit(0)
st = os.stat(path)
text = yaml.safe_dump(data, sort_keys=False, allow_unicode=True, default_flow_style=False)
fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".config.")
with os.fdopen(fd, "w", encoding="utf-8") as fh:
    fh.write(text)
os.chmod(tmp, st.st_mode & 0o7777)
os.chown(tmp, st.st_uid, st.st_gid)
os.replace(tmp, path)
with open(path, encoding="utf-8") as fh:
    back = yaml.safe_load(fh)["secret_grants"]
if user not in back["review_users"] or back["channel_options"]["approve_url"] != url:
    sys.exit("ABORT: the config did not read back as written")
PY
}
as_keeper() { runuser -u "$KEEPER_USER" -- env HOME="$KEEPER_HOME" "$@"; }
rc=0
edit_config 0 || rc=$?
((rc == 0 || rc == 3)) || die "the keeper config cannot be changed (see above)"
config_changed=no
if ((!DRY)) && ((rc == 0)); then
    cp -p "$KEEPER_CONF" "$KEEPER_CONF.prev-review"
    edit_config 1 || die "writing the keeper config failed; the old one is $KEEPER_CONF.prev-review"
    config_changed=yes
fi
restore_config() {
    [[ $config_changed == yes ]] || return 0
    cp -p "$KEEPER_CONF.prev-review" "$KEEPER_CONF"
    echo "the old keeper config is back" >&2
}
if ((!DRY)); then
    # Loads the settings, builds the channel (logs in to the mail servers)
    # and refuses a notice-only mail without a review account.
    as_keeper "$CLI" secret serve-grants --dry-run \
        || { restore_config; die "the keeper rejects the new config (see above)"; }
fi

# ------------------------------------------------------------ restart, verify
say "restart the keeper and ask it through $USER_NAME"
if ((DRY)); then
    echo "would run: systemctl restart $UNIT"
    echo "would check: review.pending through relay-review as $USER_NAME answers ok"
else
    systemctl restart "$UNIT"
    sleep 5
    if ! systemctl is-active --quiet "$UNIT"; then
        restore_config
        systemctl restart "$UNIT" || true
        die "the keeper did not start on the new config (journalctl -u $UNIT); restarted on the old one: $(systemctl is-active "$UNIT")"
    fi
    request=$(printf '{"v": %s, "op": "review.pending", "agent": "operator-setup"}' "$proto")
    answer=$(printf '%s\n' "$request" \
        | runuser -u "$USER_NAME" -- env HOME="$CLIENT_HOMES/$USER_NAME" \
            "$CLI" secret relay-review --socket "$SOCKET" || true)
    if ! "$VENV/bin/python" -I -c '
import json, sys
try:
    a = json.loads(sys.argv[1] or "{}")
except ValueError:
    a = {"error": "an unreadable answer"}
if not a.get("ok") or not isinstance(a.get("grants"), list):
    sys.exit("the keeper refused the review account: " + str(a.get("error") or "no answer"))
print("ok: the keeper answers %s (%d pending)" % (sys.argv[2], len(a["grants"])))
' "$answer" "$USER_NAME"; then
        # Notice-only mail with a review path that does not work would leave
        # nothing able to approve: go back to the old config.
        restore_config
        systemctl restart "$UNIT" || true
        die "the review path does not work; the keeper is back on the old config: $(systemctl is-active "$UNIT")"
    fi
fi

# ---------------------------------------------------------------------- report
say "done. Public information only:"
echo "review account: $USER_NAME, key $fpr, from $SOURCE_ADDR"
echo "approve URL: $APPROVE_URL"
echo "pin this host key in scitex.ai's ssh config for the review relay:"
hostkey=/etc/ssh/ssh_host_ed25519_key.pub
[[ -f $hostkey ]] && ssh-keygen -lf "$hostkey"
((DRY)) && echo "DRY RUN: nothing was changed"
exit 0
