"""Central decisions about what may leave this machine."""
import ipaddress
from urllib.parse import urlparse

from app.config import settings


def is_local_url(url) -> bool:
    """True when the URL points at this host, a private network or a compose service."""
    try:
        host = urlparse(str(url)).hostname
    except ValueError:
        return False
    if not host:
        return False
    host = host.lower()
    if host == "localhost" or host.endswith((".local", ".internal", ".localhost")):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_loopback or ip.is_private or ip.is_link_local
    except ValueError:
        pass
    # A bare name without dots is a docker compose service name
    return "." not in host


def sample_upload_allowed(url=None) -> bool:
    """Sample bytes may go to a local service always, to a remote one only when opted in."""
    if settings.share_samples_externally:
        return True
    return url is not None and is_local_url(url)


def hash_lookup_allowed() -> bool:
    """Hash only lookups need an explicit opt in. Sharing samples implies it."""
    return settings.hash_lookups_enabled or settings.share_samples_externally
