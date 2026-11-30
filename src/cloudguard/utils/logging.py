import logging
import sys

LOGGER_NAME = "cloudguard"


def configure_logging(verbose: bool = False, quiet: bool = False) -> None:
    """
    Send CloudGuard logs to stderr.

    Default level is WARNING; --verbose shows INFO and DEBUG (including
    per-rule timing); --quiet shows only errors. Raw API responses are
    never logged.
    """
    if verbose:
        level = logging.DEBUG
    elif quiet:
        level = logging.ERROR
    else:
        level = logging.WARNING

    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(level)

    # Replace handlers so repeated CLI invocations (e.g. in tests) don't
    # stack duplicate output.
    logger.handlers.clear()
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
    logger.addHandler(handler)
    logger.propagate = False


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(f"{LOGGER_NAME}.{name}")
