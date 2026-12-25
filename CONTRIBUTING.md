# Helping with EvTrace

You do not need to be a programmer. Trying EvTrace on your own logs and saying what was wrong, slow or confusing helps the most.

## Report a problem

Open an issue and choose a form. Say what you did, what you expected and what happened. **Never attach logs, screenshots or case files from a real incident.** If a log is needed to show the problem, make one on a test computer.

## Report a wrong or missing lead

Say which events were involved (event IDs and field names, with names and addresses changed), and why the lead was wrong or what EvTrace missed.

## Change the code

1. Install the .NET 10 SDK and run `Build.cmd`, or `dotnet run --project tests/EvTrace.Tests -c Release`.
2. Read `docs/ARCHITECTURE.md`.
3. Add a test that fails without your change.
4. Keep these rules:
   - Evidence is untrusted. Never run, open or follow anything found in a log.
   - Evidence files are opened read-only.
   - EvTrace makes no network connections.
   - The original log comes first. EvTrace's own wording is labeled and can be turned off.
   - Never present a lead as proof, and never hide what could not be checked.
   - Do not add packages without discussing it first.

`docs/User-Guide.html` is made from `docs/USER-GUIDE.md` with `python docs/make-guide.py`.

By contributing, you agree to license your work under GPL-3.0-only.
