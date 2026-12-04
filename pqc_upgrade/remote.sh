set -eu
action=$1
token=$2
state=/run/pqc-upgrade
config=/etc/ssh/sshd_config
timer=pqc-upgrade-$token

fail() {
    echo "$*" >&2
    exit 1
}

platform=$(
    if [ -r /etc/os-release ]; then . /etc/os-release
    elif [ -r /usr/lib/os-release ]; then . /usr/lib/os-release
    fi
    printf '%s:%s' "${ID:-unknown}" "${VERSION_ID:-unknown}"
)
case "$platform" in
    ubuntu:*|debian:*) service=ssh.service ;;
    arch:*|rhel:9|rhel:9.*|rhel:10|rhel:10.*) service=sshd.service ;;
    *) service= ;;
esac

if [ "$action" = diagnose ]; then
    daemon=unknown
    pid=$PPID
    while [ "$pid" -gt 1 ] && [ -r "/proc/$pid/status" ]; do
        name=$(cat "/proc/$pid/comm" 2>/dev/null || :)
        case "$name" in
            dropbear*) daemon=Dropbear; break ;;
            sshd*) daemon=OpenSSH; break ;;
        esac
        pid=$(awk '$1 == "PPid:" { print $2 }' "/proc/$pid/status" 2>/dev/null || :)
        case "$pid" in ''|*[!0-9]*) break ;; esac
    done
    printf 'Platform: %s\nSSH daemon: %s\n' "$platform" "$daemon"
    if [ -z "$service" ] || [ "$daemon" != OpenSSH ]; then
        echo "Read-only support. Use Check selected or Check all to verify PQC; recheck after upgrading the SSH daemon or firmware."
        exit 4
    fi
    exit 0
fi

[ -n "$service" ] || fail "This platform supports read-only checks."
[ "$(id -u)" -eq 0 ] || fail "Root privileges are required."
case "$token" in ''|*[!0-9a-f]*) fail "Invalid transaction ID." ;; esac

if [ "$action" != preview ]; then
    install -d -m 700 "$state"
    exec 9>"$state/lock"
    flock -x 9
fi

case "$action" in
    commit)
        [ -f "$state/pending" ] && [ "$(cat "$state/pending")" = "$token" ] ||
            fail "No matching pending update. The timer may already have restored it."
        systemctl stop "$timer.timer"
        rm "$state/pending"
        rm -f "$state/original" "$state/restore"
        exit 0
        ;;
    rollback)
        case "$platform" in arch:*) daemon_path=/usr/bin/sshd ;; *) daemon_path=/usr/sbin/sshd ;; esac
        flock -u 9
        if [ -f "$state/restore" ]; then
            "$state/restore" "$token" "$service" "$daemon_path"
        else
            echo "No pending configuration change."
        fi
        exit 0
        ;;
    preview|apply) ;;
    *) fail "Unknown action." ;;
esac

systemctl is-active --quiet "$service" || fail "$service is not active."
[ -z "$(systemctl show -p DropInPaths --value "$service")" ] ||
    fail "Custom SSH service drop-ins require manual review."
case "$(systemctl show -p FragmentPath --value "$service")" in
    "/lib/systemd/system/$service"|"/usr/lib/systemd/system/$service") ;;
    *) fail "Custom SSH service unit requires manual review." ;;
esac

case "$platform" in
    arch:*) daemon_path=/usr/bin/sshd; defaults=; option= ;;
    rhel:*) daemon_path=/usr/sbin/sshd; defaults=/etc/sysconfig/sshd; option=OPTIONS ;;
    *) daemon_path=/usr/sbin/sshd; defaults=/etc/default/ssh; option=SSHD_OPTS ;;
esac
start=$(systemctl show -p ExecStart --value "$service")
case "$start" in
    *"argv[]=$daemon_path -D ;"*) ;;
    *"argv[]=$daemon_path -D \$$option ;"*)
        [ -n "$option" ] || fail "Custom sshd command requires manual review." ;;
    *) fail "Custom sshd command or crypto policy arguments require manual review." ;;
esac
[ -z "$(systemctl show -p Environment --value "$service")" ] ||
    fail "SSH service environment requires manual review."
case "$(systemctl show -p EnvironmentFiles --value "$service")" in
    '') ;;
    "$defaults (ignore_errors=yes)") ;;
    *) fail "SSH service environment or crypto policy requires manual review." ;;
esac
if [ -n "$defaults" ] && [ -f "$defaults" ] &&
    awk -v key="$option" '
        /^[[:space:]]*(#|$)/ { next }
        $0 !~ ("^[[:space:]]*" key "=(\"\"|\047\047)?[[:space:]]*$") { bad=1 }
        END { exit !bad }
    ' "$defaults"; then
    fail "Custom SSH defaults require manual review."
fi
[ -f "$config" ] && [ ! -L "$config" ] || fail "Expected a regular $config."

effective() {
    "$daemon_path" -T -f "$1" | awk '$1 == "kexalgorithms" { print $2 }'
}

current=$(effective "$config")
[ -n "$current" ] || fail "Unable to determine current sshd algorithms."
# Query the daemon parser rather than assuming the client and server share a build.
preferred=
for algorithm in mlkem768x25519-sha256 sntrup761x25519-sha512 sntrup761x25519-sha512@openssh.com; do
    if [ "${platform%%:*}" = rhel ]; then
        case ",$current," in *",$algorithm,"*) ;; *) continue ;; esac
    fi
    if "$daemon_path" -t -f "$config" -o "KexAlgorithms=$algorithm" 2>/dev/null; then
        preferred=${preferred:+$preferred,}$algorithm
    fi
done
if [ -z "$preferred" ] && [ "${platform%%:*}" = rhel ]; then
    fail "The effective RHEL SSH crypto policy allows no recognized PQC KEX. Review the system policy and installed OpenSSH."
fi
[ -n "$preferred" ] || fail "OpenSSH upgrade required: sshd accepts no supported PQC KEX."
# Join unique entries with a comma, keeping the configured fallback order.
proposed=$(printf '%s\n' "$preferred,$current" |
    awk -F, '{ for (i=1;i<=NF;i++) if (!seen[$i]++) { printf "%s%s", sep, $i; sep="," } }')
printf 'File: %s\nCurrent: %s\nProposed: %s\n' "$config" "$current" "$proposed"
[ "$proposed" != "$current" ] || fail "Server policy already lists supported PQC first; review the client or route."
if [ "$action" = preview ]; then exit 0; fi
[ ! -e "$state/pending" ] || fail "Another update is pending."
printf 'Apply this policy and reload SSH? [y/N] '
IFS= read -r answer || exit 3
case "$answer" in y|Y) ;; *) exit 3 ;; esac

candidate=$(mktemp /etc/ssh/.pqc-upgrade.XXXXXX)
trap 'rm -f "$candidate"' EXIT
cp --preserve=all "$config" "$candidate"
{
    printf '# Managed by pqc-upgrade\nKexAlgorithms %s\n' "$proposed"
    if [ "$(head -n 1 "$config")" = '# Managed by pqc-upgrade' ]; then
        sed '1,2d' "$config"
    else
        cat "$config"
    fi
} >"$candidate"
"$daemon_path" -t -f "$candidate"
[ "$(effective "$candidate")" = "$proposed" ] || fail "Candidate KEX differs from the proposed policy."
cp --preserve=all "$config" "$state/original"
cat >"$state/restore" <<'RESTORE'
#!/bin/sh
set -eu
state=/run/pqc-upgrade
service=$2
daemon_path=$3
exec 9>"$state/lock"
flock -x 9
if [ ! -f "$state/pending" ] || [ "$(cat "$state/pending")" != "$1" ]; then
    echo "No matching pending update."
    exit 0
fi
file=$(mktemp /etc/ssh/.pqc-restore.XXXXXX)
trap 'rm -f "$file"' EXIT
cp --preserve=all "$state/original" "$file"
"$daemon_path" -t -f "$file"
mv -f "$file" /etc/ssh/sshd_config
systemctl reload "$service"
rm "$state/pending" "$state/original"
echo "Original SSH configuration restored and reloaded."
RESTORE
chmod 700 "$state/restore"
printf '%s\n' "$token" >"$state/pending"
if ! systemd-run --quiet --unit="$timer" --on-active=300s "$state/restore" "$token" "$service" "$daemon_path" ||
   ! systemctl is-active --quiet "$timer.timer"; then
    rm "$state/pending"
    fail "Could not arm rollback. SSH configuration was not changed."
fi
mv -f "$candidate" "$config"
systemctl reload "$service"
echo "SSH reloaded. Automatic rollback is armed for five minutes."
