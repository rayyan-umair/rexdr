<!-- REXDR v2 - Pull request template (Rayyan Umair, 2026-12-13): what every change must say before review. -->

## What changes

## Why

## How it was tested
- [ ] `pytest -q tests` and `ruff check engines core-shared scripts tests` pass
- [ ] Control catalog or setup registry changed: `python scripts/build_demo_catalog.py` re-run and its output committed
- [ ] Console change: checked in both themes, and `npm run e2e` passes against a stack
- [ ] Security-relevant change (auth, vault, nginx, secrets): noted in CHANGELOG.md under Unreleased

## Notes for the reviewer
