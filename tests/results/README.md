# tests/results

Put the screenshots of YOUR test runs here (required by the project plan):

* `agent.png` - `cd agent && python -m pytest -q`
* `server.png` - `cd server && python -m pytest -q` (with the server requirements installed, so the API tests run instead of skipping)
* `integration.png` - `python -m pytest tests\integration -v`

For reference, the build sandbox recorded: agent 132 passed; server 64 passed / 4 API modules skipped; integration 10 passed / live
end-to-end module skipped. Those skips are exactly what you need to turn into passes on your machine.
