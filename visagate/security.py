"""Guards for privileged Visagate actions (disable / uninstall / change PIN).

Two independent unlock paths are supported, matching the request: the
account's real password, or a separate Visagate-only PIN. Either is
accepted so a PIN can be handed out for quick toggling without sharing
the real system password.

IMPORTANT: password verification here deliberately does NOT go through
the system `sudo`/`login`/`kde` PAM stacks, because Visagate itself adds
a `pam_exec.so ... sufficient` face-auth line to those. If we verified
"do you know the password" via regular `sudo`, a successfully spoofed (or
just successfully recognized) face would satisfy that check too, letting
face recognition alone disable face recognition. Instead we maintain our
own tiny PAM service, `visagate-verify`, containing nothing but
`pam_unix.so` -- no face auth is ever added to it -- so this check can
only ever be satisfied by the real account password.
"""
import fcntl
import getpass
import glob
import hashlib
import hmac
import json
import os
import subprocess
import tempfile
import time

from . import config

VERIFY_SERVICE_NAME = "visagate-verify"
VERIFY_SERVICE_FILE = f"/etc/pam.d/{VERIFY_SERVICE_NAME}"

# Lockout state lives on tmpfs, not under /etc/visagate: it's meant to
# reset on reboot (a lockout surviving a reboot just because someone was
# fumbling with lighting last night is a worse user experience than the
# security gain is worth), and it needs to be safely shared/locked across
# concurrent PAM invocations (sudo + lock screen firing at once). New in
# v0.2.0.
LOCKOUT_DIR = "/run/visagate"


def ensure_verify_service():
    """Create the dedicated password-only PAM service if it doesn't exist yet."""
    if os.path.exists(VERIFY_SERVICE_FILE):
        return
    content = (
        "# Managed by Visagate.\n"
        "# Do NOT add pam_exec/face-auth lines to this file. It exists\n"
        "# specifically so Visagate's internal 'confirm your real password'\n"
        "# check can never be satisfied by face recognition.\n"
        "auth     required   pam_unix.so\n"
        "account  required   pam_unix.so\n"
    )
    with open(VERIFY_SERVICE_FILE, "w") as f:
        f.write(content)
    os.chmod(VERIFY_SERVICE_FILE, 0o644)


def verify_sudo_password():
    """Verify the real account password via the isolated visagate-verify
    PAM service (falls back to `sudo -S` only if python-pam isn't
    installed -- that fallback path IS subject to the face-auth caveat
    above, so python-pam is installed by default in install.sh)."""
    ensure_verify_service()
    username = os.environ.get("SUDO_USER") or getpass.getuser()
    pw = getpass.getpass("Enter your account password to confirm: ")
    try:
        import pam as pam_module
    except ImportError:
        print("(python-pam not installed -- falling back to `sudo -S`, which")
        print(" is satisfied by face recognition too. Run install.sh again")
        print(" to install python-pam and close this gap.)")
        proc = subprocess.run(
            ["sudo", "-S", "-k", "true"], input=pw + "\n", text=True, capture_output=True
        )
        return proc.returncode == 0
    p = pam_module.pam()
    return bool(p.authenticate(username, pw, service=VERIFY_SERVICE_NAME))


def hash_pin(pin, salt_hex=None):
    if salt_hex is None:
        salt_hex = os.urandom(16).hex()
    digest = hashlib.pbkdf2_hmac(
        "sha256", pin.encode(), bytes.fromhex(salt_hex), 200_000
    ).hex()
    return digest, salt_hex


def set_pin(pin):
    digest, salt = hash_pin(pin)
    # v0.2.2: PIN lives in its own strictly root-only file now, not in the
    # (now world-readable) main config.json -- see config.save_pin().
    config.save_pin(digest, salt)


def verify_pin(pin):
    cfg = config.load()
    if not cfg.get("pin_hash") or not cfg.get("pin_salt"):
        return False
    digest, _ = hash_pin(pin, cfg["pin_salt"])
    # v0.2.7: constant-time compare.
    return hmac.compare_digest(digest, cfg["pin_hash"])


def confirm_privileged_action(prompt="This action requires confirmation."):
    print(prompt)
    print("  1) Verify with sudo password")
    print("  2) Verify with custom PIN")
    choice = input("Choose [1/2]: ").strip()
    if choice == "1":
        return verify_sudo_password()
    if choice == "2":
        pin = getpass.getpass("Enter PIN: ")
        return verify_pin(pin)
    return False


# ---------------------------------------------------------------------------
# Lockout / cooldown (v0.2.0)
#
# Protects against repeated face-auth attempts (accidental or a deliberate
# spoofing attempt) by tripping a cooldown after N consecutive failures,
# during which PAM checks are skipped entirely and fall straight to
# password. State is a tiny JSON file on tmpfs, guarded by a real flock so
# concurrent PAM invocations (e.g. sudo in one terminal and the lock screen
# both attempting a face check at once) can't race each other into an
# inconsistent count.
# ---------------------------------------------------------------------------


# v0.2.7 security fix: lockout state used to be ONE world-writable file
# (0666 in a 1777 dir), so any local user could reset the failure counter
# (defeating the lockout) or trip it for everyone. Now each uid that runs
# visagate-auth keeps its own file, lockout-<uid>.json, written only by
# that uid (0644, so others can read it). A check only trusts files for
# root and for the uid it is running as, and only if the file is really
# owned by that uid, so another local user can neither reset nor trip
# your cooldown. Opens use O_NOFOLLOW so a planted symlink is refused.


def _state_path(uid):
    return os.path.join(LOCKOUT_DIR, f"lockout-{uid}.json")


def _lock_path(uid):
    return os.path.join(LOCKOUT_DIR, f"lockout-{uid}.lock")


def _ensure_lockout_dir():
    os.makedirs(LOCKOUT_DIR, exist_ok=True)
    if os.geteuid() == 0:
        try:
            os.chmod(LOCKOUT_DIR, 0o1777)
        except OSError:
            pass


def _with_lockout_lock(fn):
    _ensure_lockout_dir()
    fd = os.open(_lock_path(os.geteuid()), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        if os.fstat(fd).st_uid != os.geteuid():
            raise PermissionError("lockout lock file is owned by another user")
        fcntl.flock(fd, fcntl.LOCK_EX)
        return fn()
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _read_state_file(uid):
    """Read lockout-<uid>.json, trusting it only if `uid` owns it."""
    try:
        fd = os.open(_state_path(uid), os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return None
    try:
        if os.fstat(fd).st_uid != uid:
            return None
        with os.fdopen(fd, "r") as f:
            fd = None
            return json.load(f)
    except (OSError, ValueError):
        return None
    finally:
        if fd is not None:
            os.close(fd)


def _load_lockout_state():
    return _read_state_file(os.geteuid()) or {"failures": 0, "locked_until": 0}


def _save_lockout_state(state):
    _ensure_lockout_dir()
    uid = os.geteuid()
    fd, tmp = tempfile.mkstemp(prefix=f".lockout-{uid}.", dir=LOCKOUT_DIR)
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(state, f)
        os.chmod(tmp, 0o644)
        os.replace(tmp, _state_path(uid))
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def record_failure():
    """Bump the consecutive-failure counter; trip the cooldown if the
    configured threshold is reached."""
    cfg = config.load()
    max_attempts = cfg.get("lockout", {}).get("max_failed_attempts", 5)
    cooldown = cfg.get("lockout", {}).get("cooldown_seconds", 300)

    def _do():
        state = _load_lockout_state()
        state["failures"] = state.get("failures", 0) + 1
        if state["failures"] >= max_attempts:
            state["locked_until"] = time.time() + cooldown
            state["failures"] = 0
        _save_lockout_state(state)

    _with_lockout_lock(_do)


def record_success():
    """Reset the failure counter and clear any active cooldown."""
    _with_lockout_lock(lambda: _save_lockout_state({"failures": 0, "locked_until": 0}))


def is_locked_out():
    """Return (bool locked, int seconds_remaining). Looks at root's state
    (sudo/login checks) and the calling uid's own state (lock screen)."""
    locked_until = 0
    for uid in {0, os.geteuid()}:
        state = _read_state_file(uid) or {}
        locked_until = max(locked_until, state.get("locked_until", 0))
    remaining = int(locked_until - time.time())
    if remaining > 0:
        return True, remaining
    return False, 0


def clear_lockout():
    """Manually clear a cooldown (used by `sudo visagate enable`, so
    re-enabling after tuning thresholds doesn't leave you locked out from
    the tuning attempts themselves). As root this clears every user's
    cooldown file, not just root's."""
    _with_lockout_lock(lambda: _save_lockout_state({"failures": 0, "locked_until": 0}))
    if os.geteuid() == 0:
        for path in glob.glob(os.path.join(LOCKOUT_DIR, "lockout-*.json")):
            try:
                os.unlink(path)
            except OSError:
                pass
