"""crimson-recon — offline attack-surface review from saved evidence files.

crimson-recon never touches the network. It reads evidence files that were
already collected during an authorized engagement (nmap XML output, saved
HTTP response headers, DNS record JSON) and turns them into a prioritised
exposure summary with remediation notes.
"""

__version__ = "0.1.0"

__all__ = ["__version__"]
