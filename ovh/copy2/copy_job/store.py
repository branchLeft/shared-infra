"""The object-store operations the copy-2 job uses: a Protocol, a boto3 adapter and an in-memory fake.

The Protocol has no delete operation on purpose: the writer key cannot delete,
so the job cannot either. Only `BotoStore` imports boto3, lazily.
"""

from __future__ import annotations

import contextlib
import datetime
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any, Protocol


class StoreError(Exception):
    """The store answered with an error (refused, missing, or malformed)."""


@dataclass(frozen=True)
class ObjectInfo:
    key: str
    last_modified: datetime.datetime


class Store(Protocol):
    def list_objects(self, bucket: str) -> list[ObjectInfo]: ...

    def get_object(self, bucket: str, key: str) -> tuple[bytes, dict[str, str]]: ...

    def put_object(
        self, bucket: str, key: str, body: bytes, metadata: dict[str, str]
    ) -> None: ...


class MemoryStore:
    """In-memory store with made-up data only. `refuse_puts` simulates a dead writer credential."""

    def __init__(
        self,
        *,
        refuse_puts: bool = False,
        clock: Callable[[], datetime.datetime] | None = None,
    ) -> None:
        self.objects: dict[tuple[str, str], tuple[bytes, dict[str, str], datetime.datetime]] = {}
        self._refuse_puts = refuse_puts
        self._clock = clock or (lambda: datetime.datetime.now(datetime.UTC))

    def list_objects(self, bucket: str) -> list[ObjectInfo]:
        return [
            ObjectInfo(key, modified)
            for (b, key), (_, _, modified) in sorted(self.objects.items())
            if b == bucket
        ]

    def get_object(self, bucket: str, key: str) -> tuple[bytes, dict[str, str]]:
        try:
            body, metadata, _ = self.objects[(bucket, key)]
        except KeyError:
            raise StoreError(f"NoSuchKey: {key}") from None
        return body, dict(metadata)

    def put_object(
        self, bucket: str, key: str, body: bytes, metadata: dict[str, str]
    ) -> None:
        if self._refuse_puts:
            raise StoreError("AccessDenied: writer credential refused")
        self.objects[(bucket, key)] = (body, dict(metadata), self._clock())


@contextlib.contextmanager
def _translated() -> Iterator[None]:
    """Turns a botocore ClientError into StoreError. Connection faults propagate unchanged."""
    try:
        yield
    except Exception as exc:
        response = getattr(exc, "response", None)
        if isinstance(response, dict) and isinstance(response.get("Error"), dict):
            error = response["Error"]
            raise StoreError(f"{error.get('Code', '')}: {str(error.get('Message', ''))[:200]}") from None
        raise


class BotoStore:
    """`Store` over a boto3 S3 client, with the same client settings the lock probe uses."""

    def __init__(self, client: Any) -> None:
        self._client = client

    @classmethod
    def connect(cls, endpoint: str, region: str, access_key: str, secret_key: str) -> BotoStore:
        import boto3
        from botocore.config import Config

        client = boto3.client(
            "s3",
            endpoint_url=endpoint,
            region_name=region,
            aws_access_key_id=access_key,
            aws_secret_access_key=secret_key,
            config=Config(
                signature_version="s3v4",
                s3={"addressing_style": "path"},
                retries={"max_attempts": 3, "mode": "standard"},
                connect_timeout=10,
                read_timeout=60,
                request_checksum_calculation="when_required",
                response_checksum_validation="when_required",
            ),
        )
        return cls(client)

    def list_objects(self, bucket: str) -> list[ObjectInfo]:
        found: list[ObjectInfo] = []
        token: str | None = None
        while True:
            kwargs: dict[str, Any] = {"Bucket": bucket}
            if token is not None:
                kwargs["ContinuationToken"] = token
            with _translated():
                answer = self._client.list_objects_v2(**kwargs)
            for item in answer.get("Contents", []):
                found.append(ObjectInfo(item["Key"], item["LastModified"]))
            if not answer.get("IsTruncated"):
                return found
            token = answer["NextContinuationToken"]

    def get_object(self, bucket: str, key: str) -> tuple[bytes, dict[str, str]]:
        with _translated():
            answer = self._client.get_object(Bucket=bucket, Key=key)
        return answer["Body"].read(), dict(answer.get("Metadata", {}))

    def put_object(
        self, bucket: str, key: str, body: bytes, metadata: dict[str, str]
    ) -> None:
        with _translated():
            self._client.put_object(Bucket=bucket, Key=key, Body=body, Metadata=metadata)
