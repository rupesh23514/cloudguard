import importlib
import pkgutil


def load_builtin_rules() -> None:
    """
    Import every module under cloudguard.rules so that each
    @register_rule decorator runs. Python caches imports, so calling
    this more than once is safe.
    """
    for module in pkgutil.walk_packages(__path__, prefix=f"{__name__}."):
        importlib.import_module(module.name)
