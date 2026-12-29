from collections.abc import AsyncGenerator
from contextlib import AsyncExitStack, asynccontextmanager

from sqlalchemy.ext.asyncio import AsyncEngine

from phishtriage.config import Settings
from phishtriage.intel.abusech import (
    MALWAREBAZAAR_BASE,
    THREATFOX_BASE,
    URLHAUS_BASE,
    MalwareBazaarClient,
    ThreatFoxClient,
    UrlhausClient,
    make_abusech_http,
)
from phishtriage.intel.cache import IntelCache
from phishtriage.intel.client import CachedIntelClient
from phishtriage.intel.quota import DailyQuota
from phishtriage.intel.rdap import RdapClient, make_rdap_http
from phishtriage.intel.virustotal import VirusTotalClient, make_virustotal_http


@asynccontextmanager
async def open_clients(
    settings: Settings,
    cache: IntelCache | None,
    *,
    include_virustotal: bool = False,
    quota_engine: AsyncEngine | None = None,
) -> AsyncGenerator[list[CachedIntelClient]]:
    """Build every configured intel client; close all their connections on exit."""

    async with AsyncExitStack() as stack:
        clients: list[CachedIntelClient] = []

        rdap_http = await stack.enter_async_context(make_rdap_http())
        clients.append(RdapClient(rdap_http, cache))

        if settings.abusech_auth_key is not None:
            abusech_key = settings.abusech_auth_key.get_secret_value()

            for cls, source, base in (
                (UrlhausClient, "urlhaus", URLHAUS_BASE),
                (ThreatFoxClient, "threatfox", THREATFOX_BASE),
                (MalwareBazaarClient, "malwarebazaar", MALWAREBAZAAR_BASE),
            ):
                http = await stack.enter_async_context(make_abusech_http(source, base, abusech_key))
                clients.append(cls(http, cache))

        if include_virustotal and settings.virustotal_api_key is not None:
            vt_key = settings.virustotal_api_key.get_secret_value()

            quota = (
                DailyQuota(quota_engine, "virustotal", 500) if quota_engine is not None else None
            )
            http = await stack.enter_async_context(make_virustotal_http(vt_key, quota))

            clients.append(VirusTotalClient(http, cache))

        yield clients
