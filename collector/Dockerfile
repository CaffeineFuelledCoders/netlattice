# Netlattice Collector — Linux container (Unraid / Docker)
# Multi-stage: build with the .NET 8 SDK, ship on the smaller runtime image.
# There are no NuGet package references (everything comes from the BCL), so the
# build needs no internet access beyond pulling the two base images.

# ---- build ---------------------------------------------------------------
FROM mcr.microsoft.com/dotnet/sdk:8.0 AS build
WORKDIR /src
COPY nuget.config ./
COPY Netlattice.Collector.csproj ./
RUN dotnet restore Netlattice.Collector.csproj
COPY src/ ./src/
RUN dotnet publish Netlattice.Collector.csproj -c Release -o /app --no-restore

# ---- runtime -------------------------------------------------------------
FROM mcr.microsoft.com/dotnet/runtime:8.0 AS runtime
LABEL org.opencontainers.image.title="Netlattice Collector" \
      org.opencontainers.image.description="Network-connection collector and website rater for Unraid/Docker. Receives reports from Netlattice agents and serves a web UI." \
      org.opencontainers.image.vendor="Caffeine Coders" \
      org.opencontainers.image.version="3.0.9" \
      org.opencontainers.image.source="https://github.com/CaffeineFuelledCoders/netlattice" \
      org.opencontainers.image.url="https://github.com/CaffeineFuelledCoders/netlattice" \
      org.opencontainers.image.licenses="MIT"

# curl is only needed for the container HEALTHCHECK.
# libsqlite3-0 provides the native SQLite library used (via P/Invoke) when the optional
# database is enabled (NETLATTICE_DB_PATH). It adds no cost when the database is off.
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl libsqlite3-0 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY --from=build /app ./

# Config, rating cache and overrides live here — map it to a persistent share.
VOLUME ["/config"]
ENV NETLATTICE_DATA=/config \
    NETLATTICE_INGEST_PORT=47800 \
    NETLATTICE_WEB_PORT=8080 \
    DOTNET_CLI_TELEMETRY_OPTOUT=1 \
    DOTNET_gcServer=0

# 47800/tcp  = agent reports (same wire protocol as the Windows collector)
# 8080/tcp   = web UI
EXPOSE 47800/tcp 8080/tcp

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS "http://127.0.0.1:${NETLATTICE_WEB_PORT}/health" || exit 1

ENTRYPOINT ["dotnet", "NetlatticeCollector.dll"]
