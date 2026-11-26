
from __future__ import annotations

import sys

from app.store import Store, store_for_tests


def install_test_store():
    from app import store as store_module

    new_store = store_for_tests()
    store_module.store = new_store
    for module in list(sys.modules.values()):
        if isinstance(getattr(module, "store", None), Store):
            module.store = new_store
    return new_store
