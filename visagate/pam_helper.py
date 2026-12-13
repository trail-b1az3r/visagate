"""Entry point invoked by pam_exec.so at auth time.

Exit code 0  -> tell PAM the user authenticated.
Exit code != 0 -> tell PAM to fall through to the next stack entry
                  (normally the real password prompt).

pam_exec sets PAM_USER (account being authenticated) and PAM_SERVICE
(which PAM service triggered this -- "sudo", "login", "kde",
"kde-fingerprint", "sddm", etc.) in the environment; we use both.

Every attempt is logged to syslog (facility LOG_AUTH, ident "visagate")
AND to /var/log/visagate/visagate.log (see logging_setup.py, new in
v0.2.0) so a silent fall-through to password can actually be diagnosed
after the fact instead of just being a mystery exit code 1:
    sudo journalctl -t visagate -e
    sudo visagate log
"""
import fcntl
import glob
import os
import pwd
import re
import signal
import sys
import syslog
import time

# Howdy-style (v0.2.7): keep OpenBLAS/OpenMP to one thread so a face check
# doesn't spin up a thread per core on every sudo. Must be set before cv2
# and numpy are imported.
os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")
os.environ.setdefault("OMP_NUM_THREADS", "1")

from . import camera, config, recognizer, security  # noqa: E402
from .logging_setup import get_logger

# PAM services where the person is looking at a lock/login screen right
# now, as opposed to a sudo prompt in a terminal they're already sitting
# at. Used to pick the shorter recognition.timeout_seconds_greeter budget
# instead of the sudo-context timeout_seconds. New in v0.2.0.
GREETER_SERVICES = {"sddm", "sddm-greeter", "kde", "kde-np", "kde-fingerprint"}

CAMERA_LOCK_FILE = "/run/visagate/camera.lock"


def _clean(value):
    """Keep PAM-supplied strings (user/service names) on one log line."""
    return "".join(c if c.isprintable() else "?" for c in str(value))[:64]


def _abort_on_sigint(signum, frame):
    """Howdy-style (v0.2.7): Ctrl+C at the prompt stops the face check at
    once and goes to the password prompt, without counting as a failed
    attempt."""
    try:
        _log("aborted by Ctrl+C; falling back to password")
    finally:
        os._exit(1)


def _ssh_session():
    """True if this request comes from an SSH session. pam_exec does not
    hand us the caller's environment, so look at PAM_RHOST and at the
    environment of the process that called PAM (sudo, login, ...)."""
    if os.environ.get("PAM_RHOST"):
        return True
    keys = (b"SSH_CONNECTION=", b"SSH_CLIENT=", b"SSH_TTY=")
    pid = os.getppid()
    for _ in range(3):  # pam_exec's parent, and a couple of levels above
        if pid <= 1:
            break
        try:
            with open(f"/proc/{pid}/environ", "rb") as f:
                env = f.read().split(b"\0")
            if any(e.startswith(keys) for e in env):
                return True
            with open(f"/proc/{pid}/stat", "rb") as f:
                pid = int(f.read().rsplit(b")", 1)[1].split()[1])
        except (OSError, ValueError, IndexError):
            break
    return False


def _lid_closed():
    for path in glob.glob("/proc/acpi/button/lid/*/state"):
        try:
            with open(path) as f:
                if "closed" in f.read():
                    return True
        except OSError:
            pass
    return False


def _log(message, level=syslog.LOG_INFO):
    try:
        syslog.openlog(ident="visagate", facility=syslog.LOG_AUTH)
        syslog.syslog(level, message)
    except Exception:
        pass  # logging must never be the reason auth fails closed
    try:
        get_logger().info(message)
    except Exception:
        pass


def _acquire_camera_lock(timeout=3.0):
    """Serialize camera access across concurrent PAM invocations (e.g. a
    sudo prompt and the lock screen both triggering a face check within
    the same second). V4L2 devices generally only allow one exclusive
    open at a time -- without this, the loser gets a confusing
    "cannot open camera device" failure instead of a clean, explained
    fallback to password. New in v0.2.0."""
    try:
        os.makedirs("/run/visagate", exist_ok=True)
        if os.geteuid() == 0:
            os.chmod("/run/visagate", 0o1777)
        # v0.2.7: was created 0600, so once sudo (root) made it, the lock
        # screen (running as you) could never open it again until reboot
        # and always fell back to password. Now 0666, and never through a
        # symlink.
        fd = os.open(CAMERA_LOCK_FILE, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o666)
        st = os.fstat(fd)
        if st.st_uid == os.geteuid() and st.st_mode & 0o777 != 0o666:
            os.fchmod(fd, 0o666)
    except OSError:
        return None
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except BlockingIOError:
            time.sleep(0.2)
    os.close(fd)
    return None


def main():
    cfg = config.load()
    if not cfg.get("enabled"):
        sys.exit(1)  # face unlock turned off -> always fall back to password

    signal.signal(signal.SIGINT, _abort_on_sigint)

    username = os.environ.get("PAM_USER")
    if not username:
        _log("no PAM_USER in environment; falling back to password")
        sys.exit(1)

    service = _clean(os.environ.get("PAM_SERVICE", "unknown"))
    shown_user = _clean(username)

    # v0.2.7 security fix: PAM_USER is whatever was typed at a login
    # prompt, and it is used to build the model file path. A name like
    # "../../home/me/x" pointed outside /etc/visagate/models at a model
    # the typist trained. Only accept real accounts with plain names.
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,63}", username):
        _log(f"user={shown_user} service={service} SKIPPED: invalid user name")
        sys.exit(1)
    try:
        pwd.getpwnam(username)
    except KeyError:
        _log(f"user={shown_user} service={service} SKIPPED: no such user")
        sys.exit(1)

    guards = cfg.get("guards", {})
    if guards.get("abort_if_ssh", True) and _ssh_session():
        _log(f"user={shown_user} service={service} SKIPPED: SSH session")
        sys.exit(1)
    if guards.get("abort_if_lid_closed", True) and _lid_closed():
        _log(f"user={shown_user} service={service} SKIPPED: lid closed")
        sys.exit(1)

    locked, remaining = security.is_locked_out()
    if locked:
        _log(f"user={shown_user} service={service} SKIPPED: locked out, {remaining}s remaining")
        sys.exit(1)

    # Right after a cold boot (most relevant at the SDDM login screen) a
    # USB webcam can take a moment to enumerate. Give it a few seconds
    # before giving up, rather than failing closed on the very first try
    # every time the machine restarts. New in v0.2.0.
    if not camera.find_brio_devices():
        camera.wait_for_devices(timeout=cfg.get("camera_wait_seconds", 5))

    lock_fd = _acquire_camera_lock()
    if lock_fd is None:
        _log(f"user={shown_user} service={service} SKIPPED: camera busy (concurrent check in progress)")
        sys.exit(1)

    timeout_override = None
    if service in GREETER_SERVICES:
        timeout_override = cfg["recognition"].get("timeout_seconds_greeter")

    try:
        ok, info = recognizer.authenticate(username, timeout_override=timeout_override)
    except Exception as e:
        # Any camera/model error must fail closed, not crash PAM.
        _log(f"user={shown_user} service={service} EXCEPTION during authenticate(): {type(e).__name__}: {e}")
        security.record_failure()
        sys.exit(1)
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(lock_fd)

    _log(f"user={shown_user} service={service} result={'MATCH' if ok else 'NO MATCH'} info={info}")
    if ok:
        security.record_success()
        sys.exit(0)
    security.record_failure()
    sys.exit(1)


if __name__ == "__main__":
    main()
