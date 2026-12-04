import argparse
import glob
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import uuid

PQC = (
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
)
FRESH = (
    "ControlMaster=no", "ControlPath=none", "StrictHostKeyChecking=yes",
    "UpdateHostKeys=no", "ClearAllForwardings=yes", "PermitLocalCommand=no",
    "ConnectTimeout=15", "ConnectionAttempts=1", "RemoteCommand=none",
)
PASSWORD = (
    "BatchMode=no", "PreferredAuthentications=keyboard-interactive,password",
    "PubkeyAuthentication=no", "NumberOfPasswordPrompts=1",
)
ALIAS = re.compile(r"[A-Za-z0-9_.:-]+\Z")
KEX_LINE = re.compile(r"debug1: kex: algorithm: ([\w@.-]+)\Z")


def discover(config, root, stack=()):
    resolved = config.resolve()
    if resolved in stack or len(stack) >= 16:
        raise ValueError(f"recursive SSH Include: {config}")
    with config.open() as source:
        for line in source:
            directive = re.match(r"^\s*(Host|Include)(?:\s*=\s*|\s+)(.*)", line, re.I)
            if not directive:
                continue
            key, value = directive.groups()
            words = shlex.split(value, comments=True)
            if key.lower() == "host":
                yield from (word for word in words if ALIAS.fullmatch(word))
            else:
                for word in words:
                    path = Path(word).expanduser()
                    for entry in sorted(glob.glob(str(root / path))):
                        if Path(entry).is_file():
                            yield from discover(Path(entry), root, (*stack, resolved))


def ssh_options(options):
    return [part for option in options for part in ("-o", option)]


def completed_kex(log):
    algorithm = None
    for line in log.splitlines():
        match = KEX_LINE.fullmatch(line)
        if match:
            algorithm = match[1]
        if line == "debug1: SSH2_MSG_NEWKEYS received":
            return algorithm
    return None


def probe(alias, algorithms=()):
    flags = (*FRESH, "BatchMode=yes", "PreferredAuthentications=none",
             "PubkeyAuthentication=no", "ForkAfterAuthentication=no")
    if algorithms:
        flags += ("KexAlgorithms=" + ",".join(algorithms),)
    with tempfile.TemporaryDirectory() as directory:
        log = Path(directory) / "ssh.log"
        command = ["ssh", "-v", "-E", str(log), "-N", "-T", *ssh_options(flags), "--", alias]
        reason = "SSH closed before completing key exchange"
        try:
            result = subprocess.run(command, stdin=subprocess.DEVNULL,
                                    capture_output=True, timeout=15)
            stderr = result.stderr.decode(errors="replace").strip()
            if stderr:
                reason = stderr.splitlines()[-1]
        except subprocess.TimeoutExpired:
            reason = "connection timed out"
        content = log.read_text(errors="replace") if log.exists() else ""
    for line in reversed(content.splitlines()):
        if line.startswith(("Host key verification failed", "No ", "ssh: ",
                            "Unable to negotiate", "Connection closed",
                            "kex_exchange_identification:", "Bad owner or permissions",
                            "command-line:", "Connection timed out")):
            reason = line
            break
    return completed_kex(content), reason


def check(alias, algorithms):
    algorithm, reason = probe(alias)
    if algorithm in PQC:
        print(f"{alias}: PQC active ({algorithm}) [destination]")
        return "pqc"
    if algorithm is None:
        print(f"{alias}: unverified ({reason}) [destination]")
        return "unverified"
    forced, explanation = probe(alias, algorithms) if algorithms else (None, "local client lacks PQC")
    detail = ("server supports PQC; review client settings" if forced in PQC
              else f"PQC-only probe inconclusive: {explanation}")
    print(f"{alias}: classical KEX ({algorithm}) [destination] — {detail}")
    return "classical"


def check_hosts(aliases, algorithms):
    results = [check(alias, algorithms) for alias in aliases]
    print(f"Default KEX on new destination connections: {results.count('pqc')} PQC, "
          f"{results.count('classical')} classical, {results.count('unverified')} unverified")
    passed = all(result == "pqc" for result in results)
    print("All selected hosts use PQC." if passed else "PQC was not verified by default for every selected host.")
    return int(not passed)


def remote(socket, alias, script, action, token):
    args = ["/bin/sh", "-c", script, "pqc-upgrade", action, token]
    privilege = (
        'if [ "$(id -u)" = 0 ] || [ "$1" = diagnose ]; then shift; exec "$@"; fi; '
        'shift; if command -v sudo >/dev/null 2>&1; then exec sudo -- "$@"; fi; '
        'echo "Root access is required; sudo is unavailable. Use an existing root SSH alias." >&2; exit 1'
    )
    command = shlex.join(["/bin/sh", "-c", privilege, "pqc-privilege", action, *args])
    return subprocess.run(["ssh", "-S", str(socket), "-o", "ProxyCommand=false",
                           "-o", "SessionType=default", "-o", "RemoteCommand=none",
                           "-o", "StdinNull=no", "-tt", "--", alias, command]).returncode


def verify_login(alias, authentication):
    with tempfile.TemporaryDirectory() as directory:
        log = Path(directory) / "ssh.log"
        flags = (*FRESH, *authentication, "SessionType=default", "ForkAfterAuthentication=no")
        result = subprocess.run(["ssh", "-v", "-E", str(log), "-T",
                                 *ssh_options(flags), "--", alias, "true"], timeout=90)
        return (result.returncode == 0 and log.exists()
                and completed_kex(log.read_text(errors="replace")) in PQC)


def update(alias, preview, algorithms, authentication=()):
    if not preview:
        algorithm, reason = probe(alias)
        if algorithm is None:
            print(f"{alias}: update skipped; {reason}")
            return False
        if algorithm in PQC:
            print(f"{alias}: PQC already active ({algorithm})")
            return True
        if algorithms and probe(alias, algorithms)[0] in PQC:
            print(f"{alias}: server already supports PQC; review client settings")
            return True
    print(f"Alias: {alias}", flush=True)
    settings = subprocess.check_output(["ssh", "-G", "--", alias], text=True)
    for line in settings.splitlines():
        if line.startswith(("hostname ", "port ")):
            print(line, flush=True)
    script = Path(__file__).with_name("remote.sh").read_text()
    token = uuid.uuid4().hex
    with tempfile.TemporaryDirectory() as directory:
        socket = Path(directory) / "master"
        flags = tuple(option for option in FRESH if not option.startswith("Control"))
        start = ["ssh", *ssh_options((*flags, *authentication, "ControlPersist=no")),
                 "-M", "-S", str(socket), "-fNT", "--", alias]
        if subprocess.run(start).returncode:
            return False
        try:
            diagnosed = remote(socket, alias, script, "diagnose", token)
            if diagnosed == 4:
                return preview
            if diagnosed:
                return False
            if preview:
                return remote(socket, alias, script, "preview", token) == 0
            try:
                applied = remote(socket, alias, script, "apply", token)
                if applied == 3:
                    return True
                if applied == 0 and verify_login(alias, authentication):
                    if remote(socket, alias, script, "commit", token) == 0:
                        print(f"{alias}: PQC handshake and fresh SSH login verified")
                        return True
            except (KeyboardInterrupt, subprocess.TimeoutExpired):
                print(f"{alias}: verification interrupted")
            if remote(socket, alias, script, "rollback", token):
                print(f"{alias}: immediate recovery unconfirmed; the armed timer will attempt restoration")
            return False
        finally:
            subprocess.run(["ssh", "-S", str(socket), "-O", "exit", "--", alias],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def menu(aliases, algorithms):
    while True:
        print("\n1. Check selected  2. Check all  3. Preview update  4. Update selected  5. Quit")
        action = input("> ").strip()
        if action == "5":
            return 0
        if action == "2":
            check_hosts(aliases, algorithms)
            continue
        if action not in {"1", "3", "4"}:
            print("Choose 1–5.")
            continue
        for index, alias in enumerate(aliases, 1):
            print(f"{index}. {alias}")
        try:
            selected = list(dict.fromkeys(int(item) for item in input("Server numbers: ").split()))
            if not selected or any(index < 1 or index > len(aliases) for index in selected):
                raise ValueError
        except ValueError:
            print("Enter one or more listed server numbers.")
            continue
        authentication = ()
        if action in {"3", "4"}:
            method = input("Authentication [Enter: SSH config, p: password]: ").strip().lower()
            if method not in {"", "p"}:
                print("Choose SSH config or password.")
                continue
            if method == "p":
                authentication = PASSWORD
        for index in selected:
            alias = aliases[index - 1]
            if action == "1":
                check(alias, algorithms)
            elif not update(alias, preview=action == "3", algorithms=algorithms,
                            authentication=authentication):
                break


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="python3 -m pqc_upgrade",
        description=(
            "Check whether fresh SSH connections negotiate post-quantum key exchange "
            "(PQC) with your existing client settings. Run without arguments in a "
            "terminal to check hosts, preview changes, or update supported OpenSSH servers."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Examples:
  python3 -m pqc_upgrade                    Open the interactive menu
  python3 -m pqc_upgrade --all              Check all configured aliases
  python3 -m pqc_upgrade router build-box   Check two aliases

Non-interactive check exit codes:
  0  Every checked host uses PQC by default
  1  At least one host uses classical KEX or could not be verified
  2  Invalid arguments or a local setup error""",
    )
    parser.add_argument("--all", action="store_true",
                        help="check all named aliases from ~/.ssh/config and its Include files")
    parser.add_argument("aliases", nargs="*", metavar="ALIAS",
                        help="check one or more named SSH aliases")
    args = parser.parse_args(argv)
    if args.all and args.aliases:
        parser.error("choose --all or explicit aliases")
    if not (args.all or args.aliases or sys.stdin.isatty()):
        parser.error("non-interactive checks require --all or explicit aliases")
    if not shutil.which("ssh"):
        parser.error("OpenSSH client is required")
    try:
        root = Path.home() / ".ssh"
        aliases = list(dict.fromkeys(discover(root / "config", root)))
        selected = list(dict.fromkeys(args.aliases or aliases))
        if not selected:
            parser.error("no SSH aliases found")
        for alias in selected:
            if alias not in aliases:
                parser.error(f"unknown SSH alias: {alias}")
        supported = subprocess.check_output(["ssh", "-Q", "kex"], text=True).splitlines()
        algorithms = tuple(name for name in PQC if name in supported)
        if not (args.all or args.aliases):
            return menu(aliases, algorithms)
        return check_hosts(selected, algorithms)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(error, file=sys.stderr)
        return 2
    except (EOFError, KeyboardInterrupt):
        return 130
