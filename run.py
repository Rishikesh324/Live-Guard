"""Start LLM-SAST with one command and open the browser interface."""

import threading
import webbrowser

from web.app import app


def open_dashboard() -> None:
    """Open the local dashboard after Flask has started."""
    webbrowser.open_new("http://127.0.0.1:5000")


if __name__ == "__main__":
    threading.Timer(1.0, open_dashboard).start()
    print("Starting LLM-SAST. Your browser will open shortly.")
    print("Press Ctrl+C in this window when you are finished.\n")
    app.run(host="127.0.0.1", port=5000, debug=False, use_reloader=False)
