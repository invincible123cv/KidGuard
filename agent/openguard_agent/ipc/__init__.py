"""Local IPC between the service (SYSTEM) and the tray (child session): HTTP on 127.0.0.1 with a per-start token.
The tray never needs admin rights; it can only read child-readable state and make requests (which are events)."""
