"""Pytest configuration for backend/app/tests.

Redirect the default store database to a temporary directory so that importing
``app.store`` (which instantiates a module-level ``Store()``) never creates
``backend/app/storage/assistant.db`` during the test run.
"""

from __future__ import annotations

import os
import tempfile

os.environ.setdefault(
    "DB_PATH",
    os.path.join(tempfile.mkdtemp(prefix="hackfred_pytest_"), "assistant.db"),
)

# Patch the frozen settings.db_path too, in case config was already imported.
try:
    from app.config import settings as _settings

    _settings.db_path = os.environ["DB_PATH"]
except Exception:  # noqa: BLE001
    pass