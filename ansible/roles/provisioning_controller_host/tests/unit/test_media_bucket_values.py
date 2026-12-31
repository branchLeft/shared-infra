"""The two roles that name the media buckets' location hold the same values as the buckets.

The bucket location and endpoint are declared once, in hetzner/mediaBuckets.ts (MEDIA_LOCATION and
MEDIA_ENDPOINT). The provisioning controller host's customer stack (customer_s3_region and
customer_s3_endpoint) and the storage gateway (storage_gateway_region and
storage_gateway_upstream_endpoint) each name the same place. A location that moves in one and not
the others would send customers' media to a bucket the controller or gateway does not reach. These
tests read the real files, never a copy.
"""

import re
import unittest
from pathlib import Path
from typing import Final

import yaml  # type: ignore[import-untyped]

# tests/unit -> tests -> provisioning_controller_host -> roles -> ansible -> the repository root
REPO = Path(__file__).resolve().parents[5]
BUCKETS = REPO / "hetzner" / "mediaBuckets.ts"
PROVISIONING_DEFAULTS = (
    REPO / "ansible" / "roles" / "provisioning_controller_host" / "defaults" / "main.yml"
)
GATEWAY_DEFAULTS = REPO / "ansible" / "roles" / "storage_gateway" / "defaults" / "main.yml"

LOCATION_LINE: Final = re.compile(r"^export const MEDIA_LOCATION = '([a-z0-9-]+)';$", re.MULTILINE)
ENDPOINT_LINE: Final = re.compile(
    r"^export const MEDIA_ENDPOINT = `https://\$\{MEDIA_LOCATION\}\.your-objectstorage\.com`;$",
    re.MULTILINE,
)


NOT_A_MAPPING: Final = "{path} is not a mapping"
LOCATION_MISSING: Final = "hetzner/mediaBuckets.ts no longer declares MEDIA_LOCATION as a literal"
ENDPOINT_NOT_BUILT: Final = (
    "hetzner/mediaBuckets.ts no longer builds MEDIA_ENDPOINT from MEDIA_LOCATION"
)


def bucket_location(text: str) -> str:
    """The media buckets' location, as hetzner/mediaBuckets.ts declares it.

    Raises:
        AssertionError: when MEDIA_LOCATION is no longer a plain literal.
    """
    found = LOCATION_LINE.search(text)
    if found is None:
        raise AssertionError(LOCATION_MISSING)
    return found.group(1)


def bucket_endpoint(text: str, location: str) -> str:
    """The media buckets' endpoint. MEDIA_ENDPOINT must still be built from MEDIA_LOCATION.

    Raises:
        AssertionError: when MEDIA_ENDPOINT is no longer built from MEDIA_LOCATION.
    """
    if ENDPOINT_LINE.search(text) is None:
        raise AssertionError(ENDPOINT_NOT_BUILT)
    return f"https://{location}.your-objectstorage.com"


def disagreements(
    location: str,
    endpoint: str,
    roles: dict[str, dict[str, object]],
    region_key: str,
    endpoint_key: str,
) -> list[str]:
    """Each named role whose region or endpoint is not the buckets' location and endpoint."""
    wrong: list[str] = []
    for name, values in roles.items():
        if values.get(region_key) != location:
            wrong.append(f"{name}: {region_key} is {values.get(region_key)!r}, not {location!r}")
        if values.get(endpoint_key) != endpoint:
            wrong.append(
                f"{name}: {endpoint_key} is {values.get(endpoint_key)!r}, not {endpoint!r}"
            )
    return wrong


def load_defaults(path: Path) -> dict[str, object]:
    loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(loaded, dict):
        raise TypeError(NOT_A_MAPPING.format(path=path))
    return loaded


class MediaBucketValueTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = BUCKETS.read_text(encoding="utf-8")
        self.location = bucket_location(self.text)
        self.endpoint = bucket_endpoint(self.text, self.location)

    def test_the_controller_and_the_gateway_name_the_bucket_location_and_endpoint(self) -> None:
        roles: dict[str, dict[str, object]] = {
            "provisioning_controller_host": load_defaults(PROVISIONING_DEFAULTS),
            "storage_gateway": load_defaults(GATEWAY_DEFAULTS),
        }
        wrong = disagreements(
            self.location,
            self.endpoint,
            {
                "provisioning_controller_host": {
                    "region": roles["provisioning_controller_host"][
                        "provisioning_controller_host_customer_s3_region"
                    ],
                    "endpoint": roles["provisioning_controller_host"][
                        "provisioning_controller_host_customer_s3_endpoint"
                    ],
                },
                "storage_gateway": {
                    "region": roles["storage_gateway"]["storage_gateway_region"],
                    "endpoint": roles["storage_gateway"]["storage_gateway_upstream_endpoint"],
                },
            },
            "region",
            "endpoint",
        )
        self.assertEqual([], wrong)

    def test_a_role_that_names_another_location_is_reported(self) -> None:
        # Sabotage check: the comparison must find a moved location, or the test above is empty.
        wrong = disagreements(
            "nbg1",
            "https://nbg1.your-objectstorage.com",
            {
                "storage_gateway": {
                    "region": "hel1",
                    "endpoint": "https://hel1.your-objectstorage.com",
                }
            },
            "region",
            "endpoint",
        )
        self.assertEqual(2, len(wrong))

    def test_the_bucket_declaration_is_read_not_guessed(self) -> None:
        self.assertEqual(
            "nbg1",
            bucket_location(
                "export const MEDIA_LOCATION = 'nbg1';\n"
                "export const MEDIA_ENDPOINT = `https://${MEDIA_LOCATION}.your-objectstorage.com`;\n"
            ),
        )
        with self.assertRaises(AssertionError):
            bucket_location("export const MEDIA_LOCATION = process.env.LOC;\n")


if __name__ == "__main__":
    unittest.main()
