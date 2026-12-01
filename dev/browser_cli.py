"""Run a public browser package command using ordinary package imports."""
import sys


def main():
    command = sys.argv.pop(1)
    if command == "stage_wasm_repo":
        from browser.stage_wasm_repo import main as run
    elif command == "stage_plan_viewer_repo":
        from browser.stage_plan_viewer_repo import main as run
    elif command == "check_browser_surface":
        from browser.check_browser_surface import main as run
    else:
        raise SystemExit(f"unknown browser package command: {command}")
    run()


if __name__ == "__main__":
    main()
