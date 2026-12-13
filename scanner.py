#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = ["rich>=13", "netaddr>=1.2", "bleak>=0.22", "pyobjc-framework-CoreWLAN>=10; sys_platform == 'darwin'", "pillow>=10.1", "zeroconf>=0.154"]
# ///
from privacy_scanner.radar import cli

if __name__ == "__main__":
    cli()
