"""Atomic publication and durable receipts for the development mailbox."""

import hashlib
import os
from pathlib import Path
from tempfile import mkstemp
from uuid import uuid4


def directory():
    return Path(os.getenv("MAIL_DEV_DIRECTORY", ".local/mail"))


def receipt(key):
    return directory() / (hashlib.sha256(key.encode("ascii")).hexdigest() + ".eml")


def claim_marker():
    fingerprint = hashlib.sha256(os.fsencode(directory().resolve())).hexdigest()[:24]
    return "archivo:" + fingerprint


def publish(content, key=None):
    folder = directory()
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    target = receipt(key) if key else folder / (uuid4().hex + ".eml")
    if key and target.is_file():
        return
    fd, name = mkstemp(dir=folder, prefix=".correo-", suffix=".tmp")
    staging = Path(name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            # Windows rename refuses an existing destination. POSIX uses a link for the same guarantee.
            if os.name == "nt":
                staging.rename(target)
            else:
                os.link(staging, target)
        except FileExistsError:
            if not key or not target.is_file():
                raise
    finally:
        staging.unlink(missing_ok=True)
