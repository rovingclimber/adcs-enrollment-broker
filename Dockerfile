# syntax=docker/dockerfile:1.7
ARG DOTNET_SDK_IMAGE=mcr.microsoft.com/dotnet/sdk:10.0.405-noble@sha256:aff8e56307cc2389d1b07d60a2d9512402361d445be6e24630e1edf89ae50bcd
ARG DOTNET_RUNTIME_IMAGE=mcr.microsoft.com/dotnet/aspnet@sha256:e4f02c02f087efd118ac2d279306df7ef2c686945dd9e42e53a5666564830cd7
ARG SOFTHSM2_VERSION=2.6.1-2.2ubuntu3
ARG KRB5_VERSION=1.20.1-6ubuntu2.12
ARG LIBLDAP2_VERSION=2.6.10+dfsg-0ubuntu0.24.04.1
ARG SASL_GSSAPI_VERSION=2.1.28+dfsg1-5ubuntu3.2
ARG KSTART_VERSION=4.3-1

FROM ${DOTNET_SDK_IMAGE} AS build
WORKDIR /src
RUN apt-get -o Acquire::Retries=0 update \
    && apt-get -o Acquire::Retries=0 install -y --no-install-recommends apt=2.8.4ubuntu0.1 libapt-pkg6.0t64=2.8.4ubuntu0.1 libpcre2-8-0=10.42-4ubuntu2.2 libc6=2.39-0ubuntu8.13 libc-bin=2.39-0ubuntu8.13 login=1:4.13+dfsg1-4ubuntu3.4 passwd=1:4.13+dfsg1-4ubuntu3.4 dpkg=1.22.6ubuntu6.7 gcc-14-base=14.2.0-4ubuntu2~24.04.2 libgcc-s1=14.2.0-4ubuntu2~24.04.2 libstdc++6=14.2.0-4ubuntu2~24.04.2 perl-base=5.38.2-3.2ubuntu0.9 \
       openssl=3.0.13-0ubuntu3.18 util-linux=2.39.3-9ubuntu6.7 \
       softhsm2=2.6.1-2.2ubuntu3 opensc=0.25.0~rc1-1ubuntu0.2 \
    && rm -rf /var/lib/apt/lists/*
COPY Directory.Build.props PkiProxy.slnx ./
COPY src/PkiProxy.Api/PkiProxy.Api.csproj src/PkiProxy.Api/packages.lock.json src/PkiProxy.Api/
COPY tests/PkiProxy.PublicContractTests/PkiProxy.PublicContractTests.csproj tests/PkiProxy.PublicContractTests/packages.lock.json tests/PkiProxy.PublicContractTests/
RUN dotnet restore PkiProxy.slnx --locked-mode -p:NuGetAudit=true -p:NuGetAuditMode=all -p:TreatWarningsAsErrors=true
COPY src/PkiProxy.Api/ src/PkiProxy.Api/
COPY tests/PkiProxy.PublicContractTests/ tests/PkiProxy.PublicContractTests/
COPY examples/ examples/
COPY lab/device-facts/ lab/device-facts/
COPY smoke/ smoke/
RUN pkcs11_root="$(mktemp -d)" \
    && export SOFTHSM2_CONF="$pkcs11_root/softhsm2.conf" \
    && mkdir "$pkcs11_root/tokens" \
    && printf 'directories.tokendir = %s\nobjectstore.backend = file\nlog.level = ERROR\nslots.removable = false\n' "$pkcs11_root/tokens" > "$SOFTHSM2_CONF" \
    && dotnet run --no-restore --project tests/PkiProxy.PublicContractTests -c Release -- --pkcs11-provider-contract \
    && rm -rf "$pkcs11_root"
RUN dotnet run --no-restore --project tests/PkiProxy.PublicContractTests -c Release
RUN dotnet publish src/PkiProxy.Api/PkiProxy.Api.csproj -c Release --no-restore /p:UseAppHost=false /p:PathMap=/src=/_/src -o /out

FROM ${DOTNET_RUNTIME_IMAGE} AS runtime
ARG SOFTHSM2_VERSION
ARG KRB5_VERSION
ARG LIBLDAP2_VERSION
ARG SASL_GSSAPI_VERSION
ARG KSTART_VERSION
WORKDIR /app
USER root
RUN apt-get -o Acquire::Retries=0 update \
    && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=0 install -y --no-install-recommends apt=2.8.4ubuntu0.1 libapt-pkg6.0t64=2.8.4ubuntu0.1 libpcre2-8-0=10.42-4ubuntu2.2 libc6=2.39-0ubuntu8.13 libc-bin=2.39-0ubuntu8.13 login=1:4.13+dfsg1-4ubuntu3.4 passwd=1:4.13+dfsg1-4ubuntu3.4 dpkg=1.22.6ubuntu6.7 gcc-14-base=14.2.0-4ubuntu2~24.04.2 libgcc-s1=14.2.0-4ubuntu2~24.04.2 libstdc++6=14.2.0-4ubuntu2~24.04.2 perl-base=5.38.2-3.2ubuntu0.9 bsdutils=1:2.39.3-9ubuntu6.7 libblkid1=2.39.3-9ubuntu6.7 libmount1=2.39.3-9ubuntu6.7 libsmartcols1=2.39.3-9ubuntu6.7 libuuid1=2.39.3-9ubuntu6.7 mount=2.39.3-9ubuntu6.7 util-linux=2.39.3-9ubuntu6.7 libzstd1=1.5.5+dfsg2-2ubuntu0.1 tar=1.35+dfsg-3ubuntu0.5 \
       "libgssapi-krb5-2=${KRB5_VERSION}" \
       "krb5-user=${KRB5_VERSION}" \
       "libldap2=${LIBLDAP2_VERSION}" \
       "libsasl2-modules-gssapi-mit=${SASL_GSSAPI_VERSION}" \
       "kstart=${KSTART_VERSION}" \
       "libsofthsm2=${SOFTHSM2_VERSION}" \
    && rm -rf /var/lib/apt/lists/*
ENV ASPNETCORE_HTTP_PORTS=8080 \
    DOTNET_EnableDiagnostics=0
COPY --from=build --chown=$APP_UID:$APP_UID /out/ ./
USER $APP_UID
EXPOSE 8080
ENTRYPOINT ["dotnet", "PkiProxy.Api.dll"]
