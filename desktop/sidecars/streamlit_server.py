"""Windows sidecar entrypoint for the Streamlit desktop dashboard."""

from __future__ import annotations

import os
import sys

from streamlit.web import cli as streamlit_cli


def main() -> None:
    host = os.environ.get("PSL_STREAMLIT_HOST", "127.0.0.1")
    port = os.environ.get("PSL_STREAMLIT_PORT", "8501")
    sys.argv = [
        "streamlit",
        "run",
        "app.py",
        "--server.address",
        host,
        "--server.port",
        port,
        "--server.headless",
        "true",
        "--browser.gatherUsageStats",
        "false",
    ]
    raise SystemExit(streamlit_cli.main())


if __name__ == "__main__":
    main()
