"""
main.py
-------
PhishGuard application entry point.
Creates the AppController (wires all business logic and data components),
then launches the Tkinter root window (AppWindow).
Run with: python main.py
"""

from core.controller import AppController
from gui.app_window  import AppWindow


def main():
    """Initialise controller and launch the GUI."""
    controller = AppController(
        db_path  = "phishguard.db",
        log_path = "phishguard.log",
    )
    app = AppWindow(controller)
    app.mainloop()


if __name__ == "__main__":
    main()
