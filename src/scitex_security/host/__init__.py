"""Is this machine running its repaired kernel, or is it only installed?

    from scitex_security.host import check_host
    report = check_host()
    report.exit_code, report.summary     # 0 good, 1 something to do, 2 unknown
    report.kernel.running, report.kernel.newest_installed

Kernel, restart, waiting security updates and the age of the package lists,
automatic updates, end of support, and forbidden kernel modules that are loaded
all the same. Reads only: no root, no network, nothing is changed. For Ubuntu
and Debian. Command line: ``scitex-security host check``.
"""

from ._check import HostReport, check_host
from ._kernel import KernelState
from ._system import Finding
from ._updates import MAX_LIST_AGE_DAYS, Update, UpdateState

__all__ = [
    "MAX_LIST_AGE_DAYS",
    "Finding",
    "HostReport",
    "KernelState",
    "Update",
    "UpdateState",
    "check_host",
]
