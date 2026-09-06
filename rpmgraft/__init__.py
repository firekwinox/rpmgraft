"""rpmgraft: inspect, graft and diff RPM packages (pure standard library)."""
from .format import Rpm, RpmError, load

__version__ = "0.1.0"
__all__ = ["Rpm", "RpmError", "load"]
