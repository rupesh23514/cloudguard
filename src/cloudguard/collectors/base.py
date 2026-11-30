
from abc import ABC, abstractmethod
from typing import Any

from botocore.exceptions import ClientError

from cloudguard.models import CollectionError, CollectionResult


class Collector(ABC):
    service: str
    is_global: bool = False

    @abstractmethod
    def collect(
        self,
        session: Any,
        region: str | None = None,
    ) -> CollectionResult:
        raise NotImplementedError


def client_error_to_collection_error(
    service: str,
    resource_id: str,
    operation: str,
    error: ClientError,
) -> CollectionError:
    """Convert a botocore ClientError into a CollectionError."""
    details = error.response.get("Error", {})
    code = details.get("Code", "Unknown")
    message = details.get("Message", str(error))

    return CollectionError(
        service=service,
        resource_id=resource_id,
        operation=operation,
        message=f"{code}: {message}",
    )
