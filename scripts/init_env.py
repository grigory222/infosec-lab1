"""Create local secrets once without overwriting an existing .env."""

import os
import secrets
from pathlib import Path


def main():
    target = Path(__file__).resolve().parent.parent / ".env"
    content = (
        "JWT_SECRET=" + secrets.token_hex(32) + "\n"
        "BOOTSTRAP_USERNAME=labuser\n"
        "BOOTSTRAP_PASSWORD=" + secrets.token_hex(24) + "\n"
    )
    try:
        descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise SystemExit(".env already exists; it was not changed.") from None
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        stream.write(content)
    print("Created .env with random secrets. Login: labuser.")
    print("Read BOOTSTRAP_PASSWORD in .env. Keep this file local.")


if __name__ == "__main__":
    main()
