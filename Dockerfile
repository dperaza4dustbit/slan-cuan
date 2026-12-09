# Cosign for npm package attestation signing (attest-blob → DSSE .att).
FROM registry.redhat.io/rhtas/cosign-rhel9:1793960543 AS cosign-bin

FROM registry.access.redhat.com/ubi10/ubi:10.3 AS builder

# Install the builder dependencies
RUN dnf -y install \
    --setopt=install_weak_deps=false \
    --setopt=tsflags=nodocs \
    --setopt=deltarpm=0 \
    --allowerasing \
    python3.12-pip \
    python3.12-devel \
    git \
    gcc \
    make \
    krb5-devel \
    && dnf clean all \
    && mkdir -p /export/wheels

# Copy the project source code
COPY . /src/
WORKDIR /src

# Generate the wheels
RUN pip3.12 wheel --wheel-dir=/export/wheels '.[kerberos]'


# Build the final image using task-runner which includes oras and other Tekton tooling
FROM quay.io/konflux-ci/task-runner:1.8.1

LABEL \
    name="slan-cuan" \
    maintainer="Lightwell Developers" \
    licence="Apache-2.0"

# Copy the wheels from the builder stage
COPY --from=builder /export/ /

USER 0

ARG RH_IT_CERT
ARG KUBECTL_VERSION=1.27.2

# Install dependencies
RUN curl -L https://certs.corp.redhat.com/certs/Current-IT-Root-CAs.pem \
    -o /etc/pki/ca-trust/source/anchors/Current-IT-Root-CAs.pem \
    && update-ca-trust \
    && microdnf install -y \
        python3.12-pip \
        jq \
        git \
        krb5-workstation \
    && curl -L https://dl.k8s.io/release/v${KUBECTL_VERSION}/bin/linux/amd64/kubectl -o /usr/bin/kubectl \
    && chmod +x /usr/bin/kubectl \
    # for CVEs in base image
    && microdnf update -y \
    && microdnf clean all \
    && pip3.12 install --no-cache-dir --no-deps /wheels/*.whl \
    && rm -rf /wheels

# hosted-pulp CLI (static binary) used by `slan-cuan python publish`.
# Fetched through the GitLab API, as the hosted-pulp CLI docs describe: the
# release asset links need an SSO browser session, the job artifacts API does
# not. The release is pinned by job id and verified by sha256. To bump, take the
# job id from the release's `hosted-pulp-linux-amd64` asset link at
# https://gitlab.cee.redhat.com/hosted-pulp/cli/-/releases and recompute the
# sha256 of bin/hosted-pulp-linux-amd64 from that job's artifacts.
ARG HOSTED_PULP_VERSION=0.1.1
ARG HOSTED_PULP_JOB_ID=57531272
ARG HOSTED_PULP_SHA256=45d2e1c966165d5de65a325b8f46edf2060c787e37f4fdf0429a8098e12821f2
RUN mkdir /tmp/hosted-pulp \
    && curl -fsSL "https://gitlab.cee.redhat.com/api/v4/projects/hosted-pulp%2Fcli/jobs/${HOSTED_PULP_JOB_ID}/artifacts" \
        -o /tmp/hosted-pulp/artifacts.zip \
    && python3.12 -m zipfile -e /tmp/hosted-pulp/artifacts.zip /tmp/hosted-pulp/out \
    && echo "${HOSTED_PULP_SHA256}  /tmp/hosted-pulp/out/bin/hosted-pulp-linux-amd64" | sha256sum -c - \
    && install -m 0755 /tmp/hosted-pulp/out/bin/hosted-pulp-linux-amd64 /usr/local/bin/hosted-pulp \
    && rm -rf /tmp/hosted-pulp \
    && hosted-pulp version | grep -F "${HOSTED_PULP_VERSION}"

# Internal-request helpers from release-service-utils (direct signing)
COPY vendor/release-service-utils/scripts/python/helpers/ /opt/release-service-utils/helpers/
ENV PYTHONPATH="/opt/release-service-utils/helpers"

# Set the internal certificates
ENV REQUESTS_CA_BUNDLE=/etc/pki/tls/certs/ca-bundle.crt
ENV SSL_CERT_FILE=/etc/pki/tls/certs/ca-bundle.crt

# Embed Tekton Task definitions
COPY tekton/tasks/ /tekton/tasks/

# Cosign binary for generate-and-sign-npm-attestations
COPY --from=cosign-bin /usr/local/bin/cosign /usr/local/bin/cosign

# npm-to-Pulp release scripts
COPY scripts/npm/ /usr/local/bin/

# Run the CLI
ENTRYPOINT ["slan-cuan", "--verbose" ]
