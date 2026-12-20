# Contributing to portscope

Thanks for helping. Please keep the project stdlib-only and safety-first.

## Setup

```bash
git clone https://github.com/ZweeTy23/portscope
cd portscope
python -m venv .venv && . .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest
```

## Guidelines

- Python 3.9+ compatible, no third-party runtime dependencies.
- Tests must only use sockets on `127.0.0.1`. Never add tests that touch external hosts.
- Do not weaken or bypass the target safety check (`--i-own-this`).
- Keep pull requests small, with tests and a clear description.
- Report security issues privately through GitHub's "Report a vulnerability" feature.

By contributing you agree that your work is released under the MIT license.
