"""Run from the repository root: uv run python -m visual_lab."""
import argparse
import webbrowser
from contextlib import ExitStack
from pathlib import Path

from visual_lab.live import LiveController
from visual_lab.server import LabServer


def main():
    parser = argparse.ArgumentParser(description='AutoSDN-MTD visual model simulator (loopback only).')
    parser.add_argument('--port', type=int, default=8765, help='Local TCP port (default: 8765)')
    parser.add_argument('--open-browser', action='store_true', help='Open the local lab in the default browser')
    parser.add_argument('--controller-config', type=Path, help='Private configuration for the read-only live view')
    arguments = parser.parse_args()
    if not 1 <= arguments.port <= 65535:
        parser.error('--port must be between 1 and 65535')
    with ExitStack() as resources:
        try:
            live = LiveController(arguments.controller_config) if arguments.controller_config else None
            if live is not None:
                resources.callback(live.close)
            server = resources.enter_context(LabServer(arguments.port, live))
        except (OSError, ValueError, TypeError) as failure:
            parser.exit(1, f'Cannot configure the local lab: {failure}\n')
        print(f'AutoSDN-MTD visual lab: http://127.0.0.1:{server.server_port}', flush=True)
        print('Model at /; read-only controller view at /live. Ctrl+C stops the lab.', flush=True)
        if arguments.open_browser:
            webbrowser.open(f'http://127.0.0.1:{server.server_port}')
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print('\nVisual lab stopped.', flush=True)


if __name__ == '__main__':
    main()
