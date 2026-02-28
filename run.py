#!/usr/bin/env python3
"""Entry point for the Bug Fixer & Code Auditor.

Usage:
    python run.py serve                     Start the web dashboard
    python run.py audit <source>            Audit a GitHub URL or local path
    python run.py audit <source> -o out.json  Save report as JSON
"""

import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)

    command = sys.argv[1].lower()

    if command == "serve":
        import uvicorn
        import config
        print(f"\n  Bug Fixer & Code Auditor - Web Dashboard")
        print(f"  Starting server at http://{config.HOST}:{config.PORT}")
        print(f"  Model: {config.MODEL_NAME}\n")
        uvicorn.run(
            "server.app:app",
            host=config.HOST,
            port=config.PORT,
            reload=False,
        )

    elif command == "audit":
        if len(sys.argv) < 3:
            print("Error: Please provide a source to audit.")
            print("  python run.py audit https://github.com/user/repo")
            print("  python run.py audit /path/to/project")
            sys.exit(1)

        source = sys.argv[2]
        output_json = None

        if "-o" in sys.argv:
            idx = sys.argv.index("-o")
            if idx + 1 < len(sys.argv):
                output_json = sys.argv[idx + 1]

        from cli.main import run_cli_audit
        run_cli_audit(source, output_json=output_json)

    else:
        print(f"Unknown command: {command}")
        print(__doc__)
        sys.exit(1)


if __name__ == "__main__":
    main()
