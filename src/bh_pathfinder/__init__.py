"""bh-pathfinder: BloodHound quick-win hunter and Domain Admins path finder."""

try:
    from importlib.metadata import version as _pkg_version

    __version__ = _pkg_version("bh-pathfinder")
except Exception:  # running from a source tree without an install
    __version__ = "0.0.0+unknown"
