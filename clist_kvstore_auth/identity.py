# The identity a verified token yields, shared by session-token
# (sync.verify_token) and service-token (service_token.verify_service_token)
# checks so services handle both the same way.

from dataclasses import dataclass
from urllib.parse import urlparse


@dataclass(frozen=True)
class Identity:
    username: str      # bare `sub` claim — display only, never an ownership key
    iss: str            # issuer URL that actually signed/vouched for this token
    qualified_id: str   # "did:web:<host-from-iss>:users:<username>" — THE
                         # ownership/authorship key


def qualified_id(iss: str, username: str) -> str:
    host = urlparse(iss).hostname or iss
    return f"did:web:{host}:users:{username}"
